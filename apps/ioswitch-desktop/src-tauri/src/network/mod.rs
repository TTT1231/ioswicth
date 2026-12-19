//! 单档案网络：生成 Mihomo 配置、管理内核和受管应用。

pub mod clash;
mod config;
mod controller;
pub mod download;
pub mod ipcheck;
pub mod latency;
pub mod observe;
mod process;
pub(crate) mod store;
pub mod subscription;
pub mod system;

use std::{
    ffi::{OsStr, OsString},
    fmt, fs,
    io::{BufRead, BufReader, Read, Seek, SeekFrom, Write},
    net::{IpAddr, Ipv4Addr, TcpListener, TcpStream},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use clash::Download;
pub use config::render;
use process::{Apps, Job};
pub use process::{Connection, UdpEndpoint, connections, listeners, udp_endpoints};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::Value;
pub use subscription::{Failure, SubscriptionStatus};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

/// 一个档案绑定一条线路。`chain` 第一项是出口节点，其余是它依赖的中转节点。
#[derive(Clone)]
pub struct Profile {
    /// 档案的固定编号，也是它在运行目录下的文件夹名
    pub id: String,
    pub name: String,
    pub chain: Vec<clash::Hop>,
    /// 已记录的出口。首次激活时为空，核对成功后由调用方保存。
    pub exit_ip: Option<Ipv4Addr>,
    pub lan: Vec<LanRule>,
}

/// 允许当前档案访问的局域网 TCP 服务
#[derive(Clone, Serialize, Deserialize)]
pub struct LanRule {
    pub ip: Ipv4Addr,
    pub port: u16,
}

#[derive(Clone)]
pub struct App {
    pub name: String,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    /// 终端需要自己的控制台窗口
    pub console: bool,
}

/// 终端里运行的 shell。各自用自己的语法设代理变量、显示版本
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shell {
    PowerShell,
    Cmd,
    /// Git Bash 这类基于 MSYS 的 bash
    Bash,
}

/// 显示终端的程序，例如 Windows Terminal。`args` 里的 [`Host::COMMAND`]
/// 换成要运行的终端命令，没写就加在最后
#[derive(Clone, Debug)]
pub struct Host {
    pub program: PathBuf,
    pub args: Vec<String>,
}

impl Host {
    pub const COMMAND: &str = "{command}";

    fn args(&self, command: Vec<OsString>) -> Vec<OsString> {
        let mut command = Some(command);
        let mut args = vec![];
        for arg in &self.args {
            match command.take_if(|_| arg == Self::COMMAND) {
                Some(command) => args.extend(command),
                None => args.push(arg.into()),
            }
        }
        args.extend(command.into_iter().flatten());
        args
    }
}

#[derive(Clone)]
pub struct Settings {
    pub core: PathBuf,
    /// 各档案的内核文件，含密钥和节点凭据，只允许当前用户访问。停止后保留
    pub runtime_dir: PathBuf,
    /// 内核日志，不含密钥，放在运行目录之外
    pub log_file: PathBuf,
    /// 本机其他代理的端口，禁止回连
    pub known_proxies: Vec<u16>,
    pub exit_url: String,
    /// 额外信任的根证书（DER），只用于测试
    pub exit_ca: Option<Vec<u8>>,
    /// 隐藏终端窗口，只用于测试
    pub hide_console: bool,
    pub nameservers: Vec<String>,
    pub system_dns: Vec<String>,
    /// 首次尝试使用的控制端口和代理端口
    pub preferred_ports: Option<(u16, u16)>,
    pub make_secret: fn() -> String,
    pub timeout: Duration,
    /// 运行期核对出口的间隔
    pub exit_interval: Duration,
    /// 出口探测诊断日志：保留首次失败和重试结果，不含密钥
    pub probe_log_file: PathBuf,
    /// 内核日志级别；生产默认 info，需要观察内部解析线路的诊断可设为 debug
    pub log_level: String,
    /// ioswitch 下载订阅的总超时
    pub download_timeout: Duration,
    /// 测延迟访问的地址和每次测试的上限
    pub latency_url: String,
    pub latency_timeout: Duration,
    /// 激活后检查出口和 DNS 地区访问的地址。为空时不检查
    pub ip_check: Option<ipcheck::Plan>,
}

impl Settings {
    pub fn new(core: PathBuf, runtime_dir: PathBuf, log_file: PathBuf) -> Self {
        let probe_log_file = log_file.with_file_name("exit-probe.log");
        Self {
            core,
            runtime_dir,
            log_file,
            known_proxies: vec![],
            exit_url: "https://api.ipify.org".into(),
            exit_ca: None,
            hide_console: false,
            nameservers: ["1.1.1.1", "8.8.8.8"]
                .map(|ip| format!("https://{ip}/dns-query#profile-proxy"))
                .to_vec(),
            system_dns: vec!["system".into()],
            preferred_ports: None,
            make_secret: random_secret,
            timeout: Duration::from_secs(10),
            exit_interval: Duration::from_secs(60),
            probe_log_file,
            log_level: "info".into(),
            download_timeout: Duration::from_secs(60),
            latency_url: "http://cp.cloudflare.com/generate_204".into(),
            latency_timeout: Duration::from_secs(5),
            ip_check: Some(ipcheck::Plan::default()),
        }
    }
}

/// 回连拒绝覆盖的端口：配置里的代理端口、系统代理和本机正在运行的代理程序
pub fn known_proxy_ports(config_ports: &[u16]) -> Vec<u16> {
    let mut ports = config_ports.to_vec();
    ports.extend(system::system_proxy_ports());
    ports.extend(system::proxy_process_ports());
    ports.retain(|port| *port != 0);
    ports.sort_unstable();
    ports.dedup();
    ports
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Stopped,
    Starting,
    Running,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Endpoint {
    pub proxy_port: u16,
    pub controller_port: u16,
    pub core_pid: u32,
}

/// 测试注入的 Controller 健康检查；生产路径使用真实 `/version` 请求
pub type ControllerProbe = Arc<dyn Fn(Endpoint, &str) -> Result<(), String> + Send + Sync>;

#[derive(Clone, Debug, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub value: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct State {
    pub status: Status,
    pub profile: Option<String>,
    pub endpoint: Option<Endpoint>,
    pub exit_ip: Option<Ipv4Addr>,
    /// 激活时核对过的内核版本、节点类型和订阅。界面显示的是 `ip_check`，这些只留在后端
    #[serde(skip)]
    pub checks: Vec<Check>,
    /// 激活后在后台检查出口和 DNS 地区，没开检查时为空
    pub ip_check: Option<ipcheck::IpCheck>,
    pub apps: Vec<String>,
    /// 当前线路依赖的订阅。没有自动更新时为空
    pub subscriptions: Vec<SubscriptionStatus>,
    pub error: Option<String>,
}

/// 正在使用的出口，供调用方保存
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exit {
    /// 档案编号
    pub profile: String,
    pub ip: Ipv4Addr,
    /// 得到这个 IP 时出口节点的参数指纹
    pub print: String,
}

/// 订阅更新后，运行中的线路怎么处理的
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applied {
    /// 当前没有运行这个档案，或线路里没有由 ioswitch 更新的节点
    Idle,
    Updated,
    /// 节点已不在订阅里，内核会拒绝请求
    Missing,
    /// 中转的层数或来源变了，保持原线路，下次激活生效
    Deferred,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    Config(String),
    Core(String),
    Exit(String),
    /// 旧档案的进程没有清理干净
    Leftover(Vec<u32>),
    App(String),
    Command(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Config(m) => write!(f, "配置无效：{m}"),
            Self::Core(m) => write!(f, "内核启动失败：{m}"),
            Self::Exit(m) => write!(f, "出口核对失败：{m}"),
            Self::Leftover(pids) => write!(f, "旧档案的进程没有退出：{pids:?}"),
            Self::App(m) => write!(f, "应用启动失败：{m}"),
            Self::Command(m) => write!(f, "{m}"),
        }
    }
}

/// 结束受管应用，返回仍在运行的 PID
pub type Stopper = Box<dyn Fn() -> Vec<u32> + Send + Sync>;

const START_ATTEMPTS: usize = 3;
/// 内核日志写到这么大就换新文件
const LOG_LIMIT: u64 = 10 * 1024 * 1024;
const WATCH_INTERVAL: Duration = Duration::from_millis(500);
/// 管理接口连续失败这么多次才算失联，短暂卡顿不结束用户的应用
const CONTROLLER_FAILURES: u32 = 3;
const EXIT_CHECK: &str = "出口 IP";
/// 会绕过或覆盖档案代理的变量，启动应用时清除
const CONFLICTING_ENV: [&str; 5] = [
    "all_proxy",
    "ftp_proxy",
    "npm_config_proxy",
    "npm_config_https_proxy",
    "npm_config_noproxy",
];

pub struct Manager(Arc<Shared>);

struct Shared {
    settings: Settings,
    stopper: Option<Stopper>,
    controller_probe: Option<ControllerProbe>,
    /// 当前回连拒绝端口。更换配置来源后由调用方更新
    known_proxies: Mutex<Vec<u16>>,
    /// 激活、停止和故障清理互斥，同一时间只运行一个流程
    flow: Mutex<()>,
    inner: Mutex<Inner>,
}

struct Inner {
    session: Option<Session>,
    last_ports: Vec<u16>,
    state: State,
    /// 第几次出口检查。重新检查或换了会话后，旧的检查结果不再写入
    check_run: u64,
}

/// 一次激活的全部资源。丢弃时结束内核和应用，磁盘上的配置留给下次启动。
struct Session {
    apps: Apps,
    children: Vec<RunningApp>,
    core: Child,
    core_job: Job,
    log_thread: Option<thread::JoinHandle<()>>,
    endpoint: Endpoint,
    secret: String,
    /// 当前档案的文件夹
    dir: PathBuf,
    subscriptions: Vec<subscription::Tracked>,
    recorder: subscription::Recorder,
    profile: String,
    /// 内核正在使用的线路
    chain: Vec<clash::Hop>,
    /// 核对出口 IP 时的节点参数指纹
    exit_print: String,
}

struct RunningApp {
    name: String,
    child: ManagedChild,
}

enum ManagedChild {
    Standard(Child),
    Console(process::RawChild),
}

impl ManagedChild {
    fn is_running(&mut self) -> bool {
        match self {
            Self::Standard(child) => matches!(child.try_wait(), Ok(None)),
            Self::Console(child) => matches!(child.try_wait(), Ok(None)),
        }
    }
}

impl Session {
    fn healthy(&mut self) -> Result<(), String> {
        if !matches!(self.core.try_wait(), Ok(None)) {
            return Err("内核意外退出".into());
        }
        match owns_ports(self.endpoint) {
            Ok(true) => Ok(()),
            Ok(false) => Err("内核端口的归属发生变化".into()),
            Err(e) => Err(format!("无法核对内核端口：{e}")),
        }
    }

    /// 出口节点现在的参数指纹。内核自己下载的节点以它保存的文件为准
    fn live_print(&self) -> Option<String> {
        let exit = self.chain.first()?;
        if exit.download().is_none() {
            return Some(clash::fingerprint(&exit.node));
        }
        let cache = clash::read(&self.dir.join(config::provider_path(0))).ok()?;
        let nodes = cache.get("proxies")?.as_sequence()?;
        let node = nodes
            .iter()
            .find(|node| node.get("name").and_then(Value::as_str) == Some(exit.name()))?;
        Some(clash::fingerprint(node))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.apps.track_children();
        self.apps.stop();
        self.core_job.stop();
        let _ = self.core.wait();
        if let Some(thread) = self.log_thread.take() {
            let _ = thread.join();
        }
    }
}

impl Manager {
    pub fn new(settings: Settings) -> Self {
        Self::build(settings, None, None)
    }

    pub fn with_stopper(settings: Settings, stopper: Stopper) -> Self {
        Self::build(settings, Some(stopper), None)
    }

    /// 测试用：用注入的检查替代真实 Controller 请求，以验证运行期失联处理
    pub fn with_controller_probe(settings: Settings, probe: ControllerProbe) -> Self {
        Self::build(settings, None, Some(probe))
    }

    fn build(
        settings: Settings,
        stopper: Option<Stopper>,
        controller_probe: Option<ControllerProbe>,
    ) -> Self {
        let known = settings.known_proxies.clone();
        let inner = Inner {
            session: None,
            last_ports: vec![],
            state: State::empty(Status::Stopped),
            check_run: 0,
        };
        Self(Arc::new(Shared {
            settings,
            stopper,
            controller_probe,
            known_proxies: Mutex::new(known),
            flow: Mutex::new(()),
            inner: Mutex::new(inner),
        }))
    }

    /// 更新回连拒绝端口。下一次生成配置和取端口时生效。
    pub fn update_known_proxies(&self, ports: Vec<u16>) {
        let mut known = lock(&self.0.known_proxies);
        *known = ports;
    }

    pub fn settings(&self) -> &Settings {
        &self.0.settings
    }

    fn dir(&self, id: &str) -> PathBuf {
        self.0.settings.runtime_dir.join(id)
    }

    /// 决定档案用哪份线路。`live` 是刚从来源解析的结果，来源不可用时为 None，改用档案自己的底稿
    pub fn line(
        &self,
        id: &str,
        node: &str,
        live: Option<Vec<clash::Hop>>,
    ) -> Option<Vec<clash::Hop>> {
        let dir = self.dir(id);
        let Some(mut chain) = live else {
            return store::load_base(&dir, node);
        };
        if let Some(saved) = store::load_base(&dir, node) {
            clash::keep_newer(&mut chain, &saved);
        }
        Some(chain)
    }

    /// 给还没启动的档案留一份底稿
    pub fn save_base(&self, id: &str, chain: &[clash::Hop]) -> Result<(), Error> {
        store::save_base(&self.dir(id), chain)
    }

    /// 档案换了线路，丢掉原来的底稿、端口和密钥
    pub fn reset_line(&self, id: &str) {
        store::reset(&self.dir(id));
    }

    /// 删除档案的全部内核文件
    pub fn forget(&self, id: &str) {
        if !id.is_empty() {
            let _ = fs::remove_dir_all(self.dir(id));
        }
    }

    /// 停掉当前档案，再启动并核对新档案，全部通过后才启动应用
    pub fn activate(&self, profile: &Profile, apps: &[App]) -> Result<Endpoint, Error> {
        let shared = &self.0;
        let _flow = lock(&shared.flow);
        let result = shared.clean().and_then(|()| {
            let mut state = State::empty(Status::Starting);
            state.profile = Some(profile.name.clone());
            lock(&shared.inner).state = state;
            shared.start(profile)
        });
        let endpoint = match result {
            Ok(endpoint) => endpoint,
            Err(error) => {
                shared.fail(error.to_string());
                return Err(error);
            }
        };
        watch(Arc::downgrade(shared), endpoint);
        // 先放开锁：`if let` 里的临时锁会一直持有到分支结束，`check` 还要再锁一次
        let exit = lock(&shared.inner).state.exit_ip;
        if let Some(exit) = exit {
            shared.check(endpoint, exit);
        }
        for app in apps {
            shared.launch(app)?;
        }
        Ok(endpoint)
    }

    /// 重新检查当前出口和 DNS 的地区，不影响正在运行的应用
    pub fn recheck(&self) -> Result<(), Error> {
        let (endpoint, exit) = {
            let inner = lock(&self.0.inner);
            match (&inner.session, inner.state.status, inner.state.exit_ip) {
                (Some(session), Status::Running, Some(exit)) => (session.endpoint, exit),
                _ => return Err(Error::Command("当前没有激活的档案".into())),
            }
        };
        self.0.check(endpoint, exit);
        Ok(())
    }

    /// 还没启动内核就已确定无法使用，例如节点不在配置里。已有会话时不覆盖它的状态
    pub fn report_failure(&self, profile: &str, message: String) {
        let _flow = lock(&self.0.flow);
        {
            let mut inner = lock(&self.0.inner);
            if inner.session.is_some() {
                return;
            }
            inner.state.profile = Some(profile.into());
        }
        self.0.fail(message);
    }

    /// 在当前档案中启动一个应用
    pub fn launch(&self, app: &App) -> Result<u32, Error> {
        let _flow = lock(&self.0.flow);
        self.0.launch(app)
    }

    /// 打开终端。给了 `host` 就在用户选的终端程序里打开，否则用系统的控制台窗口。
    /// 隐藏窗口的测试总是用控制台窗口。`badge` 加在提示符前面，表明这是受管终端
    pub fn launch_terminal(
        &self,
        app: &App,
        shell: Shell,
        host: Option<&Host>,
        badge: Option<&str>,
    ) -> Result<u32, Error> {
        let _flow = lock(&self.0.flow);
        match host.filter(|_| !self.0.settings.hide_console) {
            Some(host) => self.0.launch_in_host(app, shell, host, badge),
            None => {
                let app = self.0.console_shell(app, shell, badge)?;
                self.0.launch(&app)
            }
        }
    }

    pub fn stop(&self) -> Result<(), Error> {
        let _flow = lock(&self.0.flow);
        match self.0.clean() {
            Ok(()) => {
                lock(&self.0.inner).state = State::empty(Status::Stopped);
                Ok(())
            }
            Err(error) => {
                self.0.fail(error.to_string());
                Err(error)
            }
        }
    }

    /// 退出软件前调用。正在启动时不等它超时：此时还没有应用，内核会随本进程一起结束
    pub fn shutdown(&self) {
        loop {
            if let Ok(_flow) = self.0.flow.try_lock() {
                let _ = self.0.clean();
                return;
            }
            if lock(&self.0.inner).state.status == Status::Starting {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn state(&self) -> State {
        let mut inner = lock(&self.0.inner);
        inner.refresh_apps();
        inner.state.subscriptions = inner.session.as_ref().map_or(vec![], |session| {
            session
                .subscriptions
                .iter()
                .map(|sub| sub.status(&session.dir, &session.recorder))
                .collect()
        });
        inner.state.clone()
    }

    /// 正在使用的出口。订阅更新后可能和激活时不同
    pub fn exit(&self) -> Option<Exit> {
        let inner = lock(&self.0.inner);
        let session = inner.session.as_ref()?;
        Some(Exit {
            profile: session.profile.clone(),
            ip: inner.state.exit_ip?,
            print: session.exit_print.clone(),
        })
    }

    /// 订阅更新后让正在运行的档案用上新节点。不重启内核，不停应用。
    /// `config` 是更新后的完整配置
    pub fn apply(&self, id: &str, config: &clash::ClashConfig) -> Result<Applied, Error> {
        let _flow = lock(&self.0.flow);
        let (at, secret, dir, old) = {
            let inner = lock(&self.0.inner);
            let Some(session) = inner
                .session
                .as_ref()
                .filter(|session| session.profile == id)
            else {
                return Ok(Applied::Idle);
            };
            (
                session.endpoint,
                session.secret.clone(),
                session.dir.clone(),
                session.chain.clone(),
            )
        };
        if !old.iter().any(clash::Hop::managed) {
            return Ok(Applied::Idle);
        }
        // 每一跳的名称和更新方式都没变，才算同一条线路
        let same = config.chain(old[0].name()).ok().filter(|new| {
            new.len() == old.len()
                && new.iter().zip(&old).all(|(new, old)| {
                    new.name() == old.name()
                        && new.managed() == old.managed()
                        && new.download().is_some() == old.download().is_some()
                })
        });
        let fresh: Vec<(usize, Option<Value>)> = old
            .iter()
            .enumerate()
            .filter(|(_, hop)| hop.managed())
            .map(|(index, hop)| {
                let node = match &same {
                    Some(new) => Some(&new[index].node),
                    None => config.managed_node(hop.name()),
                };
                let node = node.filter(|node| config::check_server(node).is_ok());
                (index, node.cloned())
            })
            .collect();
        if same.is_none() && fresh.iter().all(|(_, node)| node.is_some()) {
            return Ok(Applied::Deferred);
        }
        let mut chain = old.clone();
        let mut missing = false;
        for (index, node) in fresh {
            let name = old[index].name();
            let next = node.clone().unwrap_or_else(|| config::missing_node(name));
            config::write_provider(&dir, index, &next)?;
            let path = format!("/providers/proxies/{}", config::provider_id(index));
            let reply = controller::request(at, Some(&secret), "PUT", &path)?;
            if reply.code != 204 {
                // 内核仍在用旧节点，文件也换回来
                config::write_provider(&dir, index, &chain[index].node)?;
                return Err(Error::Command("内核不接受更新后的节点".into()));
            }
            let path = format!("/proxies/{}", config::hop_name(index));
            let group = controller::request(at, Some(&secret), "GET", &path)?;
            let lost = group.body["now"] != name;
            missing |= lost;
            if let Some(node) = node {
                chain[index].node = node;
            }
            if let Some(session) = &mut lock(&self.0.inner).session {
                session.chain = chain.clone();
                for sub in &mut session.subscriptions {
                    if sub.index == index {
                        sub.missing = lost;
                    }
                }
            }
        }
        if missing {
            return Ok(Applied::Missing);
        }
        store::write_base(&dir, &chain)?;
        Ok(Applied::Updated)
    }

    /// 让内核立即更新当前线路里由它下载的订阅。不重启内核，也不影响正在运行的应用
    pub fn refresh_subscriptions(&self) -> Result<(), Error> {
        const DOWNLOAD_WAIT: Duration = Duration::from_secs(30);
        let (at, secret, recorder, indexes) = {
            let inner = lock(&self.0.inner);
            let session = inner
                .session
                .as_ref()
                .ok_or_else(|| Error::Command("当前没有激活的档案".into()))?;
            let indexes: Vec<_> = session
                .subscriptions
                .iter()
                .filter(|sub| !sub.managed)
                .map(|sub| sub.index)
                .collect();
            (
                session.endpoint,
                session.secret.clone(),
                session.recorder.clone(),
                indexes,
            )
        };
        if indexes.is_empty() {
            return Err(Error::Command("当前线路没有自动更新的订阅".into()));
        }
        for index in indexes {
            let path = format!("/providers/proxies/{}", config::provider_id(index));
            let reply = controller::request_within(at, Some(&secret), "PUT", &path, DOWNLOAD_WAIT)?;
            if reply.code != 204 {
                // 响应可能带订阅地址，只保留固定类别
                let class = error_class(reply.body["message"].as_str().unwrap_or_default());
                recorder.fail(index, class);
                return Err(Error::Command(format!(
                    "订阅更新失败：{}",
                    subscription::reason(class)
                )));
            }
        }
        Ok(())
    }

    /// 在当前档案的环境中运行命令并等待输出。命令在独立作业中运行，
    /// 超时或档案停止时连同派生进程一起结束
    pub fn run_command(
        &self,
        program: &str,
        args: &[String],
        timeout: Duration,
    ) -> Result<CommandOutput, Error> {
        let at = {
            let inner = lock(&self.0.inner);
            if inner.state.status != Status::Running {
                return Err(Error::Command("当前没有激活的档案".into()));
            }
            inner
                .session
                .as_ref()
                .map(|session| session.endpoint)
                .ok_or_else(|| Error::Command("当前没有激活的档案".into()))?
        };
        let mut command = Command::new(program);
        command.args(args);
        apply_proxy_env(&mut command, at);
        run_observed(command, timeout, || self.state().status == Status::Running)
    }

    pub fn log_offset(&self) -> u64 {
        fs::metadata(&self.0.settings.log_file)
            .map(|meta| meta.len())
            .unwrap_or(0)
    }

    pub fn log_since(&self, offset: u64) -> String {
        let mut bytes = vec![];
        if let Ok(mut file) = fs::File::open(&self.0.settings.log_file) {
            // 日志换过新文件时从头读
            let start = file
                .metadata()
                .map_or(0, |meta| if meta.len() < offset { 0 } else { offset });
            let _ = file
                .seek(SeekFrom::Start(start))
                .and_then(|_| file.read_to_end(&mut bytes));
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// 读取指定偏移之后，包含目标的最后一条内核日志
    pub fn route_since(&self, offset: u64, target: &str) -> Option<String> {
        self.log_since(offset)
            .lines()
            .rev()
            .find(|line| line.contains(target))
            .map(str::to_owned)
    }

    /// 通过当前内核的 Controller 查询 DNS。只接受 A/AAAA 和合法域名，
    /// 仅供 DoH 诊断，不暴露任意 Controller 路径或密钥。
    pub fn dns_query(&self, name: &str, qtype: &str) -> Result<DnsQueryResult, Error> {
        if name.is_empty()
            || name.len() > 253
            || name
                .chars()
                .any(|char| matches!(char, '/' | '?' | '#' | '&' | '\\'))
        {
            return Err(Error::Command("DNS 查询域名格式不对".into()));
        }
        let qtype = qtype.to_ascii_uppercase();
        if !matches!(qtype.as_str(), "A" | "AAAA") {
            return Err(Error::Command("DNS 查询类型只支持 A 或 AAAA".into()));
        }
        let (at, secret) = {
            let inner = lock(&self.0.inner);
            if inner.state.status != Status::Running {
                return Err(Error::Command("当前没有激活的档案".into()));
            }
            let session = inner
                .session
                .as_ref()
                .ok_or_else(|| Error::Command("当前没有激活的档案".into()))?;
            (session.endpoint, session.secret.clone())
        };
        let path = format!("/dns/query?name={}&type={qtype}", percent_encode(name));
        let reply = controller::request(at, Some(&secret), "GET", &path)?;
        Ok(DnsQueryResult {
            code: reply.code,
            body: reply.body,
        })
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct DnsQueryResult {
    pub code: u16,
    pub body: serde_json::Value,
}

fn percent_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// 在独立作业中执行并采样进程树的 TCP 连接。原样使用调用方提供的环境。
pub fn run_observed(
    mut command: Command,
    timeout: Duration,
    active: impl Fn() -> bool,
) -> Result<CommandOutput, Error> {
    const SAMPLE_INTERVAL: Duration = Duration::from_millis(10);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let job = Job::new().map_err(core_error)?;
    let mut child = job
        .spawn(&mut command, CREATE_NO_WINDOW)
        .map_err(|e| Error::Command(format!("无法启动测试命令：{e}")))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| Error::Command("无法读取命令输出".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| Error::Command("无法读取命令输出".into()))?;
    let out_thread = read_pipe(stdout);
    let err_thread = read_pipe(stderr);
    let end = Instant::now() + timeout;
    let mut connections = Vec::new();
    let mut udp = Vec::new();
    let mut sample_error = None;
    let mut udp_error = None;
    let outcome = loop {
        // 先采样再检查退出，尽量保留子进程退出前的最后一段连接。
        match process::connections(job.pids()) {
            Ok(rows) => {
                for row in rows {
                    if !connections.contains(&row) {
                        connections.push(row);
                    }
                }
            }
            Err(error) => sample_error = Some(error.to_string()),
        }
        match process::udp_endpoints(job.pids()) {
            Ok(rows) => {
                for row in rows {
                    if !udp.contains(&row) {
                        udp.push(row);
                    }
                }
            }
            Err(error) => udp_error = Some(error.to_string()),
        }
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => {}
            Err(error) => break Err(Error::Command(format!("等待命令失败：{error}"))),
        }
        if Instant::now() >= end {
            break Err(Error::Command(format!(
                "命令超过 {} 秒未结束",
                timeout.as_secs()
            )));
        }
        if !active() {
            break Err(Error::Command("档案已停止，命令已结束".into()));
        }
        thread::sleep(SAMPLE_INTERVAL);
    };
    // 成功路径也收纳脱离作业的子进程，避免测试命令留下后台残留。
    let _ = job.track_children();
    // 退出后统一终止作业内/已跟踪的作业外后代；成功路径的主命令已退出。
    job.stop();
    if outcome.is_err() {
        let _ = child.wait();
    }
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    let status = outcome?;
    Ok(CommandOutput {
        code: status.code(),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        connections: sample_error.map_or(Ok(connections), Err),
        udp: udp_error.map_or(Ok(udp), Err),
    })
}

fn read_pipe<R: Read + Send + 'static>(mut pipe: R) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut bytes = vec![];
        let _ = pipe.read_to_end(&mut bytes);
        bytes
    })
}

pub struct CommandOutput {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub connections: Result<Vec<Connection>, String>,
    pub udp: Result<Vec<UdpEndpoint>, String>,
}

impl State {
    fn empty(status: Status) -> Self {
        Self {
            status,
            profile: None,
            endpoint: None,
            exit_ip: None,
            checks: vec![],
            ip_check: None,
            apps: vec![],
            subscriptions: vec![],
            error: None,
        }
    }
}

impl Inner {
    /// 移除已经退出的应用，保证界面拿到的是当前仍在运行的列表
    fn refresh_apps(&mut self) {
        let mut running = vec![];
        if let Some(session) = &mut self.session {
            session.children.retain_mut(|app| app.child.is_running());
            running = session
                .children
                .iter()
                .map(|app| app.name.clone())
                .collect();
        }
        self.state.apps = running;
    }
}

impl Shared {
    /// 清理当前会话。应用没有全部退出时仍会停掉内核，让残留进程断网。
    fn clean(&self) -> Result<(), Error> {
        let Some(session) = lock(&self.inner).session.take() else {
            return Ok(());
        };
        // 先关掉连接，再依次停应用和内核
        let _ = controller::request(
            session.endpoint,
            Some(&session.secret),
            "DELETE",
            "/connections",
        );
        let left = match &self.stopper {
            Some(stop) => stop(),
            None => {
                let mut untracked = session.apps.track_children().map_err(core_error)?;
                untracked.extend(session.apps.stop());
                untracked
            }
        };
        let core_pid = session.endpoint.core_pid;
        drop(session);
        if !left.is_empty() {
            return Err(Error::Leftover(left));
        }
        match process::listeners() {
            Ok(all) if all.iter().any(|x| x.pid == core_pid) => {
                Err(Error::Leftover(vec![core_pid]))
            }
            Ok(_) => Ok(()),
            Err(e) => Err(Error::Core(format!("无法确认旧端口已关闭：{e}"))),
        }
    }

    fn fail(&self, message: String) {
        let mut inner = lock(&self.inner);
        let profile = inner.state.profile.take();
        inner.state = State {
            profile,
            error: Some(message),
            ..State::empty(Status::Failed)
        };
    }

    /// 在后台检查出口和 DNS 的地区，不挡激活和应用。上一次还没查完就作废，
    /// 结果只写回同一个会话
    fn check(self: &Arc<Self>, endpoint: Endpoint, exit: Ipv4Addr) {
        let Some(plan) = self.settings.ip_check.clone() else {
            return;
        };
        let run = {
            let mut inner = lock(&self.inner);
            // 重新检查和停止同时发生时，会话可能已经换了
            if !inner
                .session
                .as_ref()
                .is_some_and(|session| session.endpoint == endpoint)
            {
                return;
            }
            inner.check_run += 1;
            inner.state.ip_check = Some(ipcheck::IpCheck::checking(exit));
            inner.check_run
        };
        let shared = Arc::downgrade(self);
        thread::spawn(move || {
            let current = |inner: &Inner| {
                inner.check_run == run
                    && inner
                        .session
                        .as_ref()
                        .is_some_and(|session| session.endpoint == endpoint)
            };
            let agent = match shared.upgrade() {
                Some(shared) => agent(&shared.settings, endpoint.proxy_port, true).ok(),
                None => return,
            };
            let get = |url: &str| {
                agent
                    .as_ref()
                    .map_or_else(ipcheck::Reply::default, |agent| check_reply(agent, url))
            };
            let stop = || {
                shared
                    .upgrade()
                    .is_none_or(|shared| !current(&lock(&shared.inner)))
            };
            let result = ipcheck::run(&plan, exit, &get, &stop);
            if let Some(shared) = shared.upgrade() {
                let mut inner = lock(&shared.inner);
                if current(&inner) {
                    inner.state.ip_check = Some(result);
                }
            }
        });
    }

    fn start(&self, profile: &Profile) -> Result<Endpoint, Error> {
        let mut session = self.start_core(profile)?;
        let mut checks = verify_core(&session, profile, self.settings.timeout)?;
        wait_forwarding(&mut session, self.settings.timeout)?;
        let exit = probe_exit(&self.settings, session.endpoint.proxy_port, "激活")?;
        let planned = session.exit_print.clone();
        if let Some(print) = session.live_print() {
            session.exit_print = print;
        }
        // 内核刚把出口节点更新成别的参数时，IP 跟着变是正常的
        if let Some(expected) = profile.exit_ip.filter(|expected| *expected != exit)
            && session.exit_print == planned
        {
            return Err(Error::Exit(format!("期望 {expected}，实际 {exit}")));
        }
        session.healthy().map_err(Error::Core)?;
        checks.push(Check {
            name: EXIT_CHECK,
            value: exit.to_string(),
        });

        let endpoint = session.endpoint;
        store::Controller {
            host: Ipv4Addr::LOCALHOST,
            port: endpoint.controller_port,
            secret: session.secret.clone(),
            proxy_port: endpoint.proxy_port,
            node: exit_name(profile),
            updated_at: 0,
        }
        .save(&session.dir)?;
        let mut inner = lock(&self.inner);
        inner.session = Some(session);
        inner.state.status = Status::Running;
        inner.state.endpoint = Some(endpoint);
        inner.state.exit_ip = Some(exit);
        inner.state.checks = checks;
        Ok(endpoint)
    }

    fn start_core(&self, profile: &Profile) -> Result<Session, Error> {
        let mut last = String::new();
        let dir = self.settings.runtime_dir.join(&profile.id);
        // 重启同一条线路时沿用原来的端口和密钥，被占用才换新的
        let mut saved = store::Controller::load(&dir, &exit_name(profile));
        for attempt in 0..START_ATTEMPTS {
            let (controller_port, proxy_port, secret) = match saved.take() {
                Some(saved) => (saved.port, saved.proxy_port, saved.secret),
                None => {
                    let (controller, proxy) = match self.settings.preferred_ports {
                        Some(ports) if attempt == 0 => ports,
                        _ => self.free_ports()?,
                    };
                    (controller, proxy, (self.settings.make_secret)())
                }
            };
            // 回连拒绝端口可能因配置来源、系统代理或本机代理进程变化而改变，
            // 每次生成配置都使用当前值，而不是启动时的快照。
            let mut settings = self.settings.clone();
            settings.known_proxies = lock(&self.known_proxies).clone();
            let text = render(&settings, profile, controller_port, proxy_port, &secret)?;
            lock(&self.inner).last_ports = vec![controller_port, proxy_port];
            match self.spawn_core(profile, &text, controller_port, proxy_port, secret) {
                Ok(session) => return Ok(session),
                Err(Error::Core(message)) => last = message,
                Err(error) => return Err(error),
            }
        }
        Err(Error::Core(last))
    }

    /// 取两个空闲端口，避开已知代理和上一轮用过的端口
    fn free_ports(&self) -> Result<(u16, u16), Error> {
        let mut avoid = lock(&self.known_proxies).clone();
        avoid.extend(&lock(&self.inner).last_ports);
        // 先全部占住再一起释放，保证两个端口不同
        let mut held = vec![];
        let mut ports = vec![];
        while ports.len() < 2 {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(core_error)?;
            let port = listener.local_addr().map_err(core_error)?.port();
            held.push(listener);
            if !avoid.contains(&port) {
                ports.push(port);
            }
        }
        Ok((ports[0], ports[1]))
    }

    fn spawn_core(
        &self,
        profile: &Profile,
        text: &str,
        controller_port: u16,
        proxy_port: u16,
        secret: String,
    ) -> Result<Session, Error> {
        let mut session = self.run_core(profile, text, controller_port, proxy_port, secret)?;
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            if !matches!(session.core.try_wait(), Ok(None)) {
                return Err(Error::Core("内核启动后立即退出".into()));
            }
            if owns_ports(session.endpoint).map_err(core_error)? {
                return Ok(session);
            }
            let all = process::listeners().map_err(core_error)?;
            let core_pid = session.endpoint.core_pid;
            let taken = all
                .iter()
                .find(|x| [controller_port, proxy_port].contains(&x.port) && x.pid != core_pid);
            if let Some(taken) = taken {
                return Err(Error::Core(format!("端口 {} 已被其他程序占用", taken.port)));
            }
            if Instant::now() > end {
                return Err(Error::Core("内核没有按时监听端口".into()));
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// 写入配置，通过内核自带的检查后启动
    fn run_core(
        &self,
        profile: &Profile,
        text: &str,
        controller_port: u16,
        proxy_port: u16,
        secret: String,
    ) -> Result<Session, Error> {
        let dir = &self.settings.runtime_dir.join(&profile.id);
        store::save_base(dir, &profile.chain)?;
        // 内核自己的下载标记与这里重写过的订阅缓存对不上，每次都从头记
        let _ = fs::remove_file(dir.join("cache.db"));
        let file = dir.join(store::ACTIVE);
        store::replace(&file, text)?;

        let mut check = core_command(&self.settings.core);
        check
            .arg("-t")
            .arg("-d")
            .arg(dir)
            .arg("-f")
            .arg(&file)
            .creation_flags(CREATE_NO_WINDOW);
        let check = check.output().map_err(core_error)?;
        if !check.status.success() {
            // 内核的错误可能引用节点内容，不转给界面
            return Err(Error::Config("内核不接受这个档案的节点配置".into()));
        }

        let log = store::Log::open(&self.settings.log_file, LOG_LIMIT).map_err(core_error)?;
        let mut command = core_command(&self.settings.core);
        command.arg("-d").arg(dir).arg("-f").arg(&file);
        command.stdin(Stdio::null());
        let recorder = subscription::Recorder::new(&self.settings.log_file);
        // 合并两条输出流，由这里写日志，才能限制大小
        let (reader, writer) = std::io::pipe().map_err(core_error)?;
        command
            .stderr(writer.try_clone().map_err(core_error)?)
            .stdout(writer);
        let filtered = profile
            .chain
            .iter()
            .any(|hop| hop.subscription.is_some())
            .then(|| recorder.clone());
        let log_thread = Some(
            thread::Builder::new()
                .spawn(move || match filtered {
                    // 网络错误可能带完整的订阅 URL，先脱敏再落盘
                    Some(recorder) => write_provider_log(reader, log, Some(&recorder)),
                    None => write_log(reader, log),
                })
                .map_err(core_error)?,
        );
        let core_job = Job::new().map_err(core_error)?;
        let core = core_job
            .spawn(&mut command, CREATE_NO_WINDOW)
            .map_err(core_error)?;
        let endpoint = Endpoint {
            proxy_port,
            controller_port,
            core_pid: core.id(),
        };
        Ok(Session {
            apps: Apps::default(),
            children: vec![],
            core,
            core_job,
            log_thread,
            endpoint,
            secret,
            dir: dir.clone(),
            subscriptions: subscription::track(profile),
            recorder,
            profile: profile.id.clone(),
            chain: profile.chain.clone(),
            exit_print: profile
                .chain
                .first()
                .map(|hop| clash::fingerprint(&hop.node))
                .unwrap_or_default(),
        })
    }

    fn launch(&self, app: &App) -> Result<u32, Error> {
        let mut inner = lock(&self.inner);
        let Some(session) = inner.session.as_mut() else {
            return Err(Error::App("当前没有激活的档案".into()));
        };
        let (pid, child) = if app.console {
            let env = profile_env(session.endpoint);
            let child = session
                .apps
                .launch(|job| {
                    job.spawn_console(
                        &app.program,
                        &app.args,
                        &env,
                        app.cwd.as_deref(),
                        self.settings.hide_console,
                    )
                })
                .map_err(|e| Error::App(format!("{}：{e}", app.name)))?;
            (child.id(), ManagedChild::Console(child))
        } else {
            let mut command = Command::new(&app.program);
            command.args(&app.args);
            if let Some(cwd) = &app.cwd {
                command.current_dir(cwd);
            }
            apply_proxy_env(&mut command, session.endpoint);
            command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            let child = session
                .apps
                .launch(|job| job.spawn(&mut command, CREATE_NO_WINDOW))
                .map_err(|e| Error::App(format!("{}：{e}", app.name)))?;
            (child.id(), ManagedChild::Standard(child))
        };
        session.children.push(RunningApp {
            name: app.name.clone(),
            child,
        });
        inner.refresh_apps();
        Ok(pid)
    }
}

impl Shared {
    /// Windows Terminal 这类程序通常只开一个实例，终端由已经开着的那个创建，
    /// 不是 ioswitch 的子进程，也拿不到 ioswitch 给的环境变量。所以由 PowerShell
    /// 启动后自己设好代理变量，再把 PID 写进档案目录，ioswitch 核对后接管，
    /// 停止档案时照样一起结束。
    fn launch_in_host(
        &self,
        app: &App,
        shell: Shell,
        host: &Host,
        badge: Option<&str>,
    ) -> Result<u32, Error> {
        let (endpoint, dir) = self.session_place()?;
        let failed = |message: String| Error::App(format!("{}：{message}", app.name));
        let token = random_secret();
        if token.is_empty() {
            return Err(failed("无法生成随机数".into()));
        }
        let token = &token[..16];
        let report = dir.join(format!("terminal-{token}.pid"));
        let cancel = report.with_extension("cancel");
        let cwd = app.cwd.as_deref();
        let mut command_line = vec![app.program.as_os_str().to_owned()];
        command_line.extend(app.args.iter().map(OsString::from));
        // cmd 不能报告自己的进程号，改为在命令行里留个记号，再按记号找它
        let marker = format!("ioswitch-{token}");
        match shell {
            Shell::PowerShell => {
                let mut script = powershell_script(endpoint, cwd, Some((&report, &cancel)));
                script.push_str(&powershell_prompt(badge));
                command_line.extend(["-EncodedCommand".into(), encode_command(&script).into()]);
            }
            Shell::Cmd => {
                let mut script = cmd_script(endpoint, cwd, &marker);
                if let Some(badge) = badge {
                    script = format!("{script}& {}", cmd_prompt(badge));
                }
                command_line.extend(["/k".into(), script.into()]);
            }
            Shell::Bash => {
                let rc = dir.join(format!("terminal-{token}.sh"));
                let script =
                    bash_script(endpoint, cwd, &rc, Some((&report, &cancel))) + &bash_prompt(badge);
                fs::write(&rc, script).map_err(|error| failed(error.to_string()))?;
                command_line.extend(["--rcfile".into(), unix_path(&rc).into(), "-i".into()]);
            }
        }
        let mut command = Command::new(&host.program);
        command
            .args(host.args(command_line))
            .env_clear()
            .envs(profile_env(endpoint))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        let mut launcher = command.spawn().map_err(|error| {
            failed(format!(
                "打不开终端程序 {}（{error}）",
                host.program.display()
            ))
        })?;
        let since = process::created(&launcher).unwrap_or(0);
        let reported = || match shell {
            Shell::Cmd => process::find_by_marker(&marker, &app.program, since)
                .ok()
                .flatten(),
            _ => fs::read_to_string(&report)
                .ok()
                .and_then(|text| text.trim().parse::<u32>().ok()),
        };
        // 终端程序第一次打开要初始化，慢的机器上需要十几秒
        let deadline = Instant::now() + Duration::from_secs(20);
        let pid = loop {
            if let Some(pid) = reported() {
                break pid;
            }
            if Instant::now() > deadline {
                let _ = fs::write(&cancel, "");
                let _ = launcher.kill();
                return Err(failed("没有等到终端打开".into()));
            }
            thread::sleep(Duration::from_millis(100));
        };
        // 有的终端程序本身就是窗口，会一直运行，不等它退出
        drop(launcher);
        let _ = fs::remove_file(&report);
        let mut inner = lock(&self.inner);
        let session = inner
            .session
            .as_mut()
            .ok_or_else(|| Error::App("当前没有激活的档案".into()))?;
        let child = session
            .apps
            .launch(|job| job.adopt(pid, &app.program, since))
            .map_err(|error| failed(error.to_string()))?;
        session.children.push(RunningApp {
            name: app.name.clone(),
            child: ManagedChild::Console(child),
        });
        inner.refresh_apps();
        Ok(pid)
    }

    /// 正在运行的档案的代理入口和文件夹
    fn session_place(&self) -> Result<(Endpoint, PathBuf), Error> {
        let inner = lock(&self.inner);
        let session = inner
            .session
            .as_ref()
            .ok_or_else(|| Error::App("当前没有激活的档案".into()))?;
        Ok((session.endpoint, session.dir.clone()))
    }

    /// 在控制台窗口里打开时，代理变量由 ioswitch 直接给，只需补上显示版本。
    /// 验收自带命令，不再加
    fn console_shell(&self, app: &App, shell: Shell, badge: Option<&str>) -> Result<App, Error> {
        let mut app = app.clone();
        let scripted = |flags: &[&str]| {
            app.args
                .iter()
                .any(|arg| flags.contains(&arg.to_lowercase().as_str()))
        };
        match shell {
            Shell::PowerShell
                if !scripted(&["-command", "-c", "-encodedcommand", "-file", "-f"]) =>
            {
                let script = format!("{POWERSHELL_BANNER}{}", powershell_prompt(badge));
                app.args
                    .extend(["-EncodedCommand".into(), encode_command(&script)]);
            }
            Shell::Bash if !scripted(&["-c"]) => {
                let (endpoint, dir) = self.session_place()?;
                let token = random_secret();
                let rc = dir.join(format!("terminal-{}.sh", token.get(..16).unwrap_or("rc")));
                let script =
                    bash_script(endpoint, app.cwd.as_deref(), &rc, None) + &bash_prompt(badge);
                fs::write(&rc, script)
                    .map_err(|error| Error::App(format!("{}：{error}", app.name)))?;
                app.args
                    .extend(["--rcfile".into(), unix_path(&rc), "-i".into()]);
            }
            // cmd 在控制台窗口里自己会显示版本
            Shell::Cmd if !scripted(&["/c", "/k"]) => {
                if let Some(badge) = badge {
                    app.args.extend(["/k".into(), cmd_prompt(badge)]);
                }
            }
            _ => {}
        }
        Ok(app)
    }
}

/// 打开终端时先显示版本，例如“PowerShell 7.7.1”。带了启动命令的 PowerShell
/// 不会自己显示
pub const POWERSHELL_BANNER: &str = "Write-Host \"$(if ($PSVersionTable.PSEdition -eq 'Core') { 'PowerShell' } else { 'Windows PowerShell' }) $($PSVersionTable.PSVersion)\"\n";

/// 终端打开后先执行的脚本：设好代理变量，再报告自己的 PID。
/// 等待超时后 ioswitch 会留下 `cancel`，这时终端直接退出，不留下不受管的进程
fn powershell_script(at: Endpoint, cwd: Option<&Path>, report: Option<(&Path, &Path)>) -> String {
    let quote = |value: &str| format!("'{}'", value.replace('\'', "''"));
    let path = |path: &Path| quote(&path.to_string_lossy());
    let names = CONFLICTING_ENV.map(quote).join(",");
    let mut script = format!(
        "{names} | ForEach-Object {{ Remove-Item -LiteralPath \"Env:\\$_\" -ErrorAction Ignore }}\n"
    );
    for (key, value) in proxy_vars(at) {
        script.push_str(&format!("$env:{key} = {}\n", quote(&value)));
    }
    if let Some(cwd) = cwd {
        script.push_str(&format!("Set-Location -LiteralPath {}\n", path(cwd)));
    }
    if let Some((report, cancel)) = report {
        let temp = report.with_extension("tmp");
        script.push_str(&format!(
            "if (Test-Path -LiteralPath {cancel}) {{ exit }}\n\
             [IO.File]::WriteAllText({temp}, \"$PID\")\n\
             [IO.File]::Move({temp}, {report})\n",
            cancel = path(cancel),
            temp = path(&temp),
            report = path(report),
        ));
    }
    script.push_str(POWERSHELL_BANNER);
    script
}

/// 在原来的提示符前面加上标识。用户自己的配置文件先读完，主题设的提示符也照样包进去
fn powershell_prompt(badge: Option<&str>) -> String {
    badge.map_or_else(String::new, |badge| {
        format!(
            "$global:IoswitchPrompt = $function:prompt\n\
             function global:prompt {{ '{} ' + (& $global:IoswitchPrompt) }}\n",
            badge.replace('\'', "''")
        )
    })
}

/// 接在 cmd 的 `/k` 命令后面。标识里只有字母和数字，不用转义
fn cmd_prompt(badge: &str) -> String {
    format!("prompt {badge} $P$G")
}

/// Git Bash 的提示符分两行，标识加在输入命令的那一行
fn bash_prompt(badge: Option<&str>) -> String {
    badge.map_or_else(String::new, |badge| {
        format!(
            "__ioswitch_badge='{}'\n\
             __ioswitch_nl='\\n'\n\
             case \"$PS1\" in\n\
             *\"$__ioswitch_nl\"*) PS1=\"${{PS1%\"$__ioswitch_nl\"*}}$__ioswitch_nl$__ioswitch_badge ${{PS1##*\"$__ioswitch_nl\"}}\" ;;\n\
             *) PS1=\"$__ioswitch_badge $PS1\" ;;\n\
             esac\n\
             unset __ioswitch_badge __ioswitch_nl\n",
            badge.replace('\'', "'\\''")
        )
    })
}

/// 代理变量的全部写法。PowerShell 和 cmd 的变量名不分大小写，bash 要分别清掉
fn proxy_names() -> Vec<String> {
    let names = proxy_vars(Endpoint {
        proxy_port: 0,
        controller_port: 0,
        core_pid: 0,
    })
    .map(|(key, _)| key);
    CONFLICTING_ENV
        .iter()
        .chain(names.iter())
        .flat_map(|name| [name.to_string(), name.to_uppercase()])
        .fold(vec![], |mut all, name| {
            if !all.contains(&name) {
                all.push(name);
            }
            all
        })
}

/// cmd 的 `/k` 命令：清掉冲突的变量，设好代理，再显示版本。`marker` 只用来找到这个进程。
/// 不用引号，终端程序转交命令行时可能改写引号
fn cmd_script(at: Endpoint, cwd: Option<&Path>, marker: &str) -> String {
    let mut parts: Vec<String> = CONFLICTING_ENV
        .iter()
        .map(|name| format!("set {name}="))
        .collect();
    parts.extend(
        proxy_vars(at)
            .into_iter()
            .map(|(key, value)| format!("set {key}={value}")),
    );
    if let Some(cwd) = cwd {
        parts.push(format!("cd /d {}", cwd.display()));
    }
    parts.extend(["ver".into(), format!("rem {marker}")]);
    parts.join("& ")
}

/// bash 的启动文件。先照常读入 Git Bash 的登录设置和用户自己的设置，再设代理。
/// 读完就删掉自己
fn bash_script(
    at: Endpoint,
    cwd: Option<&Path>,
    rc: &Path,
    report: Option<(&Path, &Path)>,
) -> String {
    let quote = |value: &str| format!("'{}'", value.replace('\'', "'\\''"));
    let path = |path: &Path| quote(&unix_path(path));
    let mut script = String::from(
        "[ -f /etc/profile ] && . /etc/profile\n\
         if [ -f ~/.bash_profile ]; then . ~/.bash_profile; elif [ -f ~/.bashrc ]; then . ~/.bashrc; fi\n",
    );
    script.push_str(&format!("unset {}\n", proxy_names().join(" ")));
    for (key, value) in proxy_vars(at) {
        script.push_str(&format!("export {key}={}\n", quote(&value)));
    }
    if let Some(cwd) = cwd {
        script.push_str(&format!("cd {}\n", path(cwd)));
    }
    if let Some((report, cancel)) = report {
        let temp = report.with_extension("tmp");
        script.push_str(&format!(
            "[ -e {cancel} ] && exit\n\
             cat /proc/$$/winpid > {temp} && mv {temp} {report}\n",
            cancel = path(cancel),
            temp = path(&temp),
            report = path(report),
        ));
    }
    script.push_str(&format!("rm -f {}\n", path(rc)));
    script.push_str("echo \"GNU bash ${BASH_VERSION%%(*}\"\n");
    script
}

/// bash 认得 `C:/Users` 这种写法
fn unix_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// PowerShell 的 -EncodedCommand：UTF-16LE 再 Base64。
/// 不用明文是因为 wt.exe 会把分号当成自己的命令分隔符
pub fn encode_command(script: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, byte)| n | u32::from(*byte) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(TABLE[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn core_command(core: &Path) -> Command {
    let mut command = Command::new(core);
    // 这些变量会覆盖配置文件中的管理接口设置
    for (key, _) in
        std::env::vars_os().filter(|(key, _)| key.to_string_lossy().starts_with("CLASH_"))
    {
        command.env_remove(key);
    }
    command
}

// 错误原文可能含完整的 URL、认证信息或订阅正文。仅输出固定类别。
fn provider_error_class(line: &str) -> &'static str {
    line.split_once(" pull error: ")
        .map_or("unknown", |(_, message)| error_class(message))
}

fn error_class(message: &str) -> &'static str {
    let message = message.trim_end_matches(['"', '\r']);
    // v1.19.33 的 Get 错误带 URL，读取响应体超时则是裸 context 错误。
    let detail = message.rsplit_once("\": ").map_or(message, |(_, e)| e);
    match detail {
        s if s.contains("TLS handshake timeout") => "tls_timeout",
        s if s.contains("x509:") => "certificate",
        s if s.contains("no such host") => "dns",
        s if s.contains("connection reset") || s.contains("forcibly closed") => "reset",
        s if s.contains("connection refused") => "refused",
        s if s.contains("dial tcp") && s.contains("timeout") => "connect_timeout",
        s if s.contains("context deadline exceeded") || s.contains("i/o timeout") => {
            if message.starts_with("Get ") {
                "request_timeout"
            } else if message.starts_with("context deadline exceeded") || s.contains("reading body")
            {
                "body_timeout"
            } else {
                "timeout"
            }
        }
        "EOF" | "unexpected EOF" => "incomplete",
        s if s.starts_with("401 ") => "http_401",
        s if s.starts_with("403 ") => "http_403",
        s if s.starts_with("404 ") => "http_404",
        s if s.starts_with("429 ") => "http_429",
        s if s.starts_with("503 ") => "http_503",
        s if s.starts_with("5") && s.get(3..4) == Some(" ") => "http_5xx",
        s if s.contains("yaml:")
            || s.contains("doesn't have any proxy")
            || s.contains("file must have") =>
        {
            "parse"
        }
        _ => "unknown",
    }
}

/// 当前线路的出口节点名
fn exit_name(profile: &Profile) -> String {
    profile
        .chain
        .first()
        .and_then(|hop| hop.node["name"].as_str())
        .unwrap_or_default()
        .into()
}

fn write_log(reader: impl Read, mut log: impl Write) {
    for mut line in BufReader::new(reader).split(b'\n').map_while(Result::ok) {
        line.push(b'\n');
        let _ = log.write_all(&line);
    }
}

fn write_provider_log(
    reader: impl Read,
    mut log: impl Write,
    recorder: Option<&subscription::Recorder>,
) {
    for bytes in BufReader::new(reader).split(b'\n').map_while(Result::ok) {
        let line = String::from_utf8_lossy(&bytes);
        // 订阅解析失败还可能回显原文。保留转发和 DoH 诊断，不保存下载器的详细报错。
        let safe = if line.contains("[Provider]")
            || line.contains("profile-provider-")
            || (line.contains("://") && !line.contains("[DNS]"))
        {
            if line.contains("level=error") || line.contains("level=warning") {
                let ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis();
                let class = provider_error_class(&line);
                let _ = writeln!(log, "[Provider] 订阅更新异常 class={class} ms={ms}");
                // 缓存过期等提示不是下载失败，不计入
                if let Some(recorder) = recorder
                    && line.contains(" pull error: ")
                    && let Some(index) = provider_index(&line)
                {
                    recorder.fail(index, class);
                }
                continue;
            } else {
                "[Provider] 已隐藏订阅详细信息"
            }
        } else {
            &line
        };
        let _ = writeln!(log, "{safe}");
    }
}

fn provider_index(line: &str) -> Option<usize> {
    let (_, rest) = line.split_once("profile-provider-")?;
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

fn apply_proxy_env(command: &mut Command, at: Endpoint) {
    // 测试命令、桌面应用、交互终端共用同一份环境。
    command.env_clear().envs(profile_env(at));
}

fn profile_env(at: Endpoint) -> Vec<(OsString, OsString)> {
    let mut env: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(key, _)| !proxy_env_overridden(key))
        .collect();
    env.extend(
        proxy_vars(at)
            .into_iter()
            .map(|(key, value)| (key.into(), value.into())),
    );
    env
}

/// 终端和应用都要带上的代理变量
fn proxy_vars(at: Endpoint) -> [(&'static str, String); 4] {
    let proxy = format!("http://127.0.0.1:{}", at.proxy_port);
    [
        ("http_proxy", proxy.clone()),
        ("https_proxy", proxy),
        ("no_proxy", "localhost,127.0.0.1".into()),
        // Node.js 的内置 fetch 和默认 HTTP(S) Agent 需要显式启用环境代理。
        ("NODE_USE_ENV_PROXY", "1".into()),
    ]
}

fn proxy_env_overridden(key: &OsStr) -> bool {
    let key = key.to_string_lossy();
    [
        "http_proxy",
        "https_proxy",
        "no_proxy",
        "NODE_USE_ENV_PROXY",
    ]
    .iter()
    .chain(CONFLICTING_ENV.iter())
    .any(|name| key.eq_ignore_ascii_case(name))
}

fn controller_healthy(shared: &Shared, at: Endpoint, secret: &str) -> Result<(), String> {
    if let Some(probe) = &shared.controller_probe {
        return probe(at, secret);
    }
    let reply = controller::request(at, Some(secret), "GET", "/version")
        .map_err(|error| error.to_string())?;
    if reply.code != 200 {
        return Err(format!("管理接口返回状态码 {}", reply.code));
    }
    if reply.body["version"]
        .as_str()
        .is_none_or(|version| version.is_empty())
    {
        return Err("管理接口版本响应无效".into());
    }
    Ok(())
}

/// 持续检查内核、端口归属、Controller 和出口，异常时停掉受管应用
fn watch(shared: Weak<Shared>, endpoint: Endpoint) {
    thread::spawn(move || {
        let Some(interval) = shared.upgrade().map(|s| s.settings.exit_interval) else {
            return;
        };
        let mut next_exit = Instant::now() + interval;
        let mut failures = 0;
        // 上一轮核对时的指纹。内核先写文件再换节点，连续两轮相同才确定新节点已经生效
        let mut settled = None;
        loop {
            thread::sleep(WATCH_INTERVAL);
            let Some(shared) = shared.upgrade() else {
                return;
            };
            // 只读取当前会话的凭据做一次 Controller 检查；请求在 flow 锁之外进行，
            // 避免 Controller 卡住时阻塞停止/切档。随后在 flow 锁内核对会话未变。
            let current = {
                let inner = lock(&shared.inner);
                inner
                    .session
                    .as_ref()
                    .filter(|session| session.endpoint == endpoint)
                    .map(|session| (session.endpoint, session.secret.clone()))
            };
            let Some((at, secret)) = current else {
                return;
            };
            let mut changed = None;
            let mut accepted = None;
            if Instant::now() > next_exit {
                let known = lock(&shared.inner).state.exit_ip;
                let prints = || {
                    let inner = lock(&shared.inner);
                    let session = inner.session.as_ref()?;
                    Some((session.exit_print.clone(), session.live_print()?))
                };
                // 暂时连不上不算出口变化：请求只会失败，不会改走其他线路
                if let (Some(known), Ok(exit)) = (
                    known,
                    probe_exit(&shared.settings, endpoint.proxy_port, "运行期"),
                ) {
                    match prints() {
                        // 出口节点的参数更新过，新 IP 是正常结果
                        Some((old, live)) if old != live => {
                            if known != exit || settled.as_ref() == Some(&live) {
                                accepted = Some((exit, live.clone()));
                            }
                            settled = Some(live);
                        }
                        _ if known != exit => {
                            changed = Some(format!("出口从 {known} 变成 {exit}"));
                        }
                        _ => {}
                    }
                }
                next_exit = Instant::now() + interval;
            }
            // 内核退出和端口变化由下面的 healthy 立即处理，不受这里的次数影响
            let controller_error = match controller_healthy(&shared, at, &secret) {
                Ok(()) => {
                    failures = 0;
                    None
                }
                Err(error) => {
                    failures += 1;
                    (failures >= CONTROLLER_FAILURES).then_some(error)
                }
            };
            let _flow = lock(&shared.flow);
            let mut inner = lock(&shared.inner);
            let problem = match &mut inner.session {
                Some(session) if session.endpoint == endpoint && session.secret == secret => {
                    if !session.children.is_empty() {
                        let _ = session.apps.track_children();
                    }
                    let Session {
                        subscriptions,
                        dir,
                        recorder,
                        ..
                    } = session;
                    for sub in subscriptions {
                        if sub.poll(dir, recorder) && controller_error.is_none() {
                            sub.check(at, &secret);
                        }
                    }
                    if let Some((_, print)) = &accepted {
                        session.exit_print = print.clone();
                    }
                    session.healthy().err().or(controller_error).or(changed)
                }
                _ => return,
            };
            let mut moved = None;
            if let Some((exit, _)) = accepted {
                inner.state.exit_ip = Some(exit);
                for check in &mut inner.state.checks {
                    if check.name == EXIT_CHECK {
                        check.value = exit.to_string();
                    }
                }
                // 出口换了，原来的检查结果不再成立
                if inner
                    .state
                    .ip_check
                    .as_ref()
                    .is_some_and(|check| check.exit != exit)
                {
                    moved = Some(exit);
                }
            }
            drop(inner);
            if let Some(exit) = moved.filter(|_| problem.is_none()) {
                shared.check(endpoint, exit);
            }
            if let Some(problem) = problem {
                shared.fail(match shared.clean() {
                    Ok(()) => format!("{problem}，已停止受管应用"),
                    Err(error) => format!("{problem}，{error}"),
                });
                return;
            }
        }
    });
}

/// 内核只监听预期的两个回环端口
fn owns_ports(at: Endpoint) -> std::io::Result<bool> {
    let mut owned: Vec<_> = process::listeners()?
        .into_iter()
        .filter(|x| x.pid == at.core_pid)
        .collect();
    owned.sort_by_key(|x| x.port);
    let mut expected = [at.proxy_port, at.controller_port];
    expected.sort_unstable();
    Ok(owned.iter().map(|x| x.port).eq(expected)
        && owned.iter().all(|x| x.ip == Ipv4Addr::LOCALHOST))
}

/// 把配置里的节点类型和 Mihomo `/proxies` 返回的类型归一到同一个名字。
/// 不认识的类型一律视为不可验证，不能用“只排除 Reject”来放行直连节点。
fn canonical_proxy_type(kind: &str) -> Option<&'static str> {
    match kind.to_ascii_lowercase().as_str() {
        "socks5" | "socks" => Some("socks5"),
        "http" => Some("http"),
        "ss" | "shadowsocks" => Some("shadowsocks"),
        "vmess" => Some("vmess"),
        "vless" => Some("vless"),
        "trojan" => Some("trojan"),
        "snell" => Some("snell"),
        "hysteria" => Some("hysteria"),
        "hysteria2" | "hy2" => Some("hysteria2"),
        "tuic" => Some("tuic"),
        "wireguard" | "wg" => Some("wireguard"),
        "ssh" => Some("ssh"),
        "mieru" => Some("mieru"),
        "anytls" => Some("anytls"),
        "shadowtls" => Some("shadowtls"),
        _ => None,
    }
}

fn expected_proxy_type(node: &Value) -> Result<&'static str, Error> {
    let kind = node
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Core("档案节点缺少类型".into()))?;
    canonical_proxy_type(kind)
        .ok_or_else(|| Error::Core(format!("档案节点类型不受支持或不可作为代理：{kind}")))
}

/// 等内核刷新过期的订阅缓存。超时返回 false，此时内核仍在使用旧节点。
fn wait_refresh(session: &Session, index: usize, sub: &Download, deadline: Instant) -> bool {
    let file = session.dir.join(config::provider_path(index));
    loop {
        let modified = fs::metadata(&file).and_then(|meta| meta.modified()).ok();
        if modified > sub.modified {
            // 内核先写文件再替换节点，留出切换时间
            thread::sleep(Duration::from_millis(100));
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// Listener 可能早于首次订阅下载就绪。只等待空 provider，已加载却缺少固定节点时直接拒绝。
fn subscription_member(
    session: &Session,
    index: usize,
    name: &str,
    deadline: Instant,
) -> Result<serde_json::Value, Error> {
    let get =
        |path: &str| controller::request(session.endpoint, Some(&session.secret), "GET", path);
    let path = format!("/providers/proxies/{}", config::provider_id(index));
    loop {
        let provider = get(&path)?.body;
        if let Some(nodes) = provider["proxies"]
            .as_array()
            .filter(|nodes| !nodes.is_empty())
        {
            let group = get(&format!("/proxies/{}", config::hop_name(index)))?.body;
            if group["type"] != "Selector"
                || group["now"] != name
                || group["all"] != serde_json::json!([name])
            {
                return Err(Error::Core(
                    "订阅未提供档案绑定的唯一节点，已拒绝激活".into(),
                ));
            }
            return nodes
                .iter()
                .find(|item| item["name"] == name)
                .cloned()
                .ok_or_else(|| Error::Core("无法核对档案订阅节点".into()));
        }
        if Instant::now() >= deadline {
            return Err(Error::Core("订阅未按时加载，已拒绝激活".into()));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn verify_core(
    session: &Session,
    profile: &Profile,
    timeout: Duration,
) -> Result<Vec<Check>, Error> {
    let get = |secret: Option<&str>, path: &str| {
        controller::request(session.endpoint, secret, "GET", path)
    };
    let secret = Some(session.secret.as_str());
    if get(None, "/version")?.code != 401 {
        return Err(Error::Core("管理接口没有校验密钥".into()));
    }
    let version = get(secret, "/version")?;
    let Some(version) = version.body["version"]
        .as_str()
        .filter(|_| version.code == 200)
    else {
        return Err(Error::Core("无法读取内核版本".into()));
    };
    let config = get(secret, "/configs")?.body;
    let expected = config["mode"] == "rule"
        && config["ipv6"] == false
        && config["allow-lan"] == false
        && config["tun"]["enable"] == false;
    if !expected {
        return Err(Error::Core("运行中的配置与档案不一致".into()));
    }
    let deadline = Instant::now() + timeout;
    let mut exit_type = None;
    let mut stale = vec![];
    for (index, hop) in profile.chain.iter().enumerate() {
        // 刚从订阅下载的节点可能换了协议，只要仍是可用的代理类型就接受
        let mut downloaded = hop.needs_initial_download();
        let node = if hop.subscription.is_some() {
            if let Some(sub) = hop.download().filter(|sub| sub.expired()) {
                downloaded = wait_refresh(session, index, sub, deadline);
                if !downloaded {
                    stale.push(index);
                }
            }
            subscription_member(session, index, hop.name(), deadline)?
        } else {
            get(secret, &format!("/proxies/{}", config::hop_name(index)))?.body
        };
        let actual = node["type"].as_str().unwrap_or_default();
        let actual_type = canonical_proxy_type(actual)
            .ok_or_else(|| Error::Core("运行节点类型不可作为档案代理".into()))?;
        if !downloaded {
            let expected = expected_proxy_type(&hop.node)?;
            if actual_type != expected {
                return Err(Error::Core(format!(
                    "运行节点类型与档案不一致：期望 {expected}，实际 {actual}"
                )));
            }
        }
        if index == 0 {
            exit_type = Some(actual.to_string());
        }
    }
    let mut checks = vec![
        Check {
            name: "内核版本",
            value: version.into(),
        },
        Check {
            name: "运行配置",
            value: "已关闭 TUN、IPv6 和局域网访问".into(),
        },
        Check {
            name: "节点类型",
            value: exit_type.ok_or_else(|| Error::Core("档案没有绑定节点".into()))?,
        },
    ];
    for (index, sub) in profile
        .chain
        .iter()
        .enumerate()
        .filter_map(|(index, hop)| Some((index, hop.download()?)))
    {
        let interval = if sub.interval.is_multiple_of(3600) {
            format!("{} 小时", sub.interval / 3600)
        } else {
            format!("{} 秒", sub.interval)
        };
        let route = if sub.proxy == "DIRECT" {
            "仅订阅下载直连"
        } else {
            "经档案代理下载"
        };
        checks.push(Check {
            name: "订阅更新",
            value: if stale.contains(&index) {
                format!("每 {interval}，{route}。本次刷新未完成，暂用旧缓存")
            } else {
                format!("每 {interval}，{route}")
            },
        });
    }
    Ok(checks)
}

/// 内核先监听端口，加载完才开始转发，其间会直接断开连接，不能当成线路不通。
/// 请求一个本机临时端口，收到连接就说明已经开始转发，不访问外网。
fn wait_forwarding(session: &mut Session, timeout: Duration) -> Result<(), Error> {
    let end = Instant::now() + timeout;
    while Instant::now() < end {
        session.healthy().map_err(Error::Core)?;
        if forwards(session.endpoint.proxy_port).unwrap_or(false) {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err(Error::Core("内核没有按时开始转发".into()))
}

fn forwards(proxy_port: u16) -> std::io::Result<bool> {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    target.set_nonblocking(true)?;
    let address = target.local_addr()?;
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port))?;
    write!(
        stream,
        "CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n\r\n"
    )?;
    let end = Instant::now() + Duration::from_millis(500);
    while Instant::now() < end {
        if target.accept().is_ok() {
            return Ok(true);
        }
        thread::sleep(Duration::from_millis(10));
    }
    Ok(false)
}

/// 记录出口探测诊断。写入失败不影响激活，但正常的首次失败/重试结果会保留。
fn record_probe(settings: &Settings, stage: &str, attempt: &str, message: &str) {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis())
        .unwrap_or(0);
    let message = message.replace(['\r', '\n'], " ");
    if let Ok(mut file) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&settings.probe_log_file)
    {
        let _ = writeln!(
            file,
            "{timestamp} stage={stage} attempt={attempt} {message}"
        );
    }
}

/// 经档案入口发请求的客户端，不跟随跳转。`any_status` 为 true 时非 2xx 也照常返回响应
fn agent(
    settings: &Settings,
    proxy_port: u16,
    any_status: bool,
) -> Result<ureq::Agent, ureq::Error> {
    use ureq::tls::{Certificate, RootCerts, TlsConfig};

    let roots = match &settings.exit_ca {
        Some(der) => RootCerts::new_with_certs(&[Certificate::from_der(der).to_owned()]),
        None => RootCerts::WebPki,
    };
    Ok(ureq::Agent::config_builder()
        .proxy(Some(ureq::Proxy::new(&format!(
            "http://127.0.0.1:{proxy_port}"
        ))?))
        .timeout_global(Some(settings.timeout))
        .max_redirects(0)
        .http_status_as_error(!any_status)
        .tls_config(TlsConfig::builder().root_certs(roots).build())
        .build()
        .new_agent())
}

/// 出口检查的一次请求。正文没读完就不能用，只保留限流：收到 429 响应头就算限流
fn check_reply(agent: &ureq::Agent, url: &str) -> ipcheck::Reply {
    let Ok(mut response) = agent.get(url).call() else {
        return ipcheck::Reply::default();
    };
    let status = response.status().as_u16();
    match response
        .body_mut()
        .with_config()
        .limit(64 * 1024)
        .read_to_string()
    {
        Ok(body) => ipcheck::Reply { status, body },
        Err(_) => ipcheck::Reply {
            status: if status == 429 { 429 } else { 0 },
            body: String::new(),
        },
    }
}

/// 经 Listener 访问 HTTPS 服务，返回对方看到的 IPv4 地址。
/// 首次失败即使被重试成功也会记录，避免丢失间歇性激活失败的诊断信息。
fn probe_exit(settings: &Settings, proxy_port: u16, stage: &str) -> Result<Ipv4Addr, Error> {
    let fail = |e: ureq::Error| Error::Exit(format!("无法通过档案线路访问检测服务：{e}"));
    let agent = agent(settings, proxy_port, false).map_err(fail)?;
    let request = || {
        agent
            .get(&settings.exit_url)
            .call()?
            .body_mut()
            .read_to_string()
    };
    let first = request();
    let first_error = first.as_ref().err().map(ToString::to_string);
    if let Some(error) = &first_error {
        record_probe(settings, stage, "首次", &format!("失败：{error}"));
    }
    let text = match first {
        Ok(text) => text,
        Err(_) => match request() {
            Ok(text) => {
                record_probe(settings, stage, "重试", "成功");
                text
            }
            Err(error) => {
                let second = error.to_string();
                record_probe(settings, stage, "重试", &format!("失败：{second}"));
                return Err(Error::Exit(format!(
                    "无法通过档案线路访问检测服务：首次尝试：{}；重试：{second}",
                    first_error.unwrap_or_default()
                )));
            }
        },
    };
    match text.trim().parse() {
        Ok(IpAddr::V4(ip)) => Ok(ip),
        Ok(IpAddr::V6(ip)) => Err(Error::Exit(format!("出口不是 IPv4 地址：{ip}"))),
        Err(_) => Err(Error::Exit("检测服务没有返回 IP 地址".into())),
    }
}

/// 档案目录只允许当前用户访问，里面的配置含有密钥和节点凭据
pub(crate) fn protect(dir: &Path) -> Result<(), Error> {
    fs::create_dir_all(dir).map_err(core_error)?;
    let user = format!("{}\\{}", env("USERDOMAIN")?, env("USERNAME")?);
    let output = Command::new("icacls")
        .arg(dir)
        .args(["/inheritance:r", "/grant:r", &format!("{user}:(OI)(CI)F")])
        // 有的系统会给新目录直接加上 SYSTEM 和管理员的权限，不算继承，要单独去掉
        .args(["/remove:g", "*S-1-5-18", "*S-1-5-32-544"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(core_error)?;
    if output.status.success() {
        Ok(())
    } else {
        Err(Error::Config("无法限制运行目录的访问权限".into()))
    }
}

fn env(key: &str) -> Result<String, Error> {
    std::env::var(key).map_err(|_| Error::Config(format!("缺少环境变量 {key}")))
}

fn random_secret() -> String {
    let mut bytes = [0; 32];
    // 随机源不可用时返回空串，生成配置会因此中止
    match getrandom::fill(&mut bytes) {
        Ok(()) => bytes.iter().map(|byte| format!("{byte:02x}")).collect(),
        Err(_) => String::new(),
    }
}

fn core_error(error: std::io::Error) -> Error {
    Error::Core(error.to_string())
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::{
        Endpoint, Host, bash_prompt, bash_script, canonical_proxy_type, cmd_prompt, cmd_script,
        encode_command, percent_encode, powershell_prompt, powershell_script, unix_path,
        write_provider_log,
    };

    #[test]
    fn cmd_script_sets_proxy_without_quotes() {
        let at = Endpoint {
            proxy_port: 7890,
            controller_port: 0,
            core_pid: 0,
        };
        let script = cmd_script(
            at,
            Some(std::path::Path::new(r"C:\Users\A B")),
            "ioswitch-x",
        );
        assert!(script.starts_with("set all_proxy=& "));
        assert!(script.contains("& set http_proxy=http://127.0.0.1:7890& "));
        assert!(script.ends_with(r"& cd /d C:\Users\A B& ver& rem ioswitch-x"));
        assert!(!script.contains('"'));
    }

    /// 三种 shell 的提示符前面都加上标识。Git Bash 两行的提示符加在输入命令的那一行
    #[test]
    fn startup_scripts_add_badge_to_prompt() {
        use std::process::{Command, Stdio};

        let run = |mut command: Command, input: &str| {
            use std::io::Write as _;
            let mut child = command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(input.as_bytes())
                .unwrap();
            let output = child.wait_with_output().unwrap();
            String::from_utf8_lossy(&output.stdout).into_owned()
                + &String::from_utf8_lossy(&output.stderr)
        };
        let pwsh = crate::app::powershell()
            .expect("需要 PowerShell 7")
            .to_owned();
        let mut command = Command::new(&pwsh);
        let script = format!(
            "function global:prompt {{ 'PS> ' }}\n{}Write-Output (prompt)\n",
            powershell_prompt(Some("US01"))
        );
        command.args(["-NoProfile", "-NonInteractive", "-EncodedCommand"]);
        command.arg(encode_command(&script));
        assert!(run(command, "").contains("US01 PS> "));

        let mut command = Command::new(std::env::var_os("ComSpec").unwrap());
        command.args(["/d", "/k"]).arg(cmd_prompt("io01"));
        let text = run(command, "exit\r\n");
        assert!(
            text.lines()
                .any(|line| line.starts_with("io01 ") && line.contains(">exit")),
            "{text}"
        );

        let dir = std::env::temp_dir().join(format!("ioswitch-badge-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rc = dir.join("prompt.sh");
        for (ps1, shown) in [(r"\u@\h\n$ ", r"\u@\h\nio01 $ "), ("$ ", "io01 $ ")] {
            let script = format!("PS1='{ps1}'\n{}", bash_prompt(Some("io01")));
            std::fs::write(&rc, script).unwrap();
            let mut command = Command::new(crate::app::git_bash().expect("需要 Git Bash"));
            command.arg("--rcfile").arg(unix_path(&rc)).arg("-i");
            let text = run(command, "printf '[%s]' \"$PS1\"\nexit\n");
            assert!(text.contains(&format!("[{shown}]")), "{text}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 三种 shell 各跑一次自己真实的启动脚本，再用同一个子程序（cmd 的 `set` 和 `cd`）
    /// 看它们留给子进程的环境：代理变量对、冲突的变量清掉、在指定目录、先显示版本。
    /// 业务请求只依赖这份环境，完整验收在 PowerShell 里跑一次就够了
    #[test]
    fn startup_scripts_give_children_the_proxy() {
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        let at = Endpoint {
            proxy_port: 7890,
            controller_port: 0,
            core_pid: 0,
        };
        let proxy = "http://127.0.0.1:7890";
        let dir = std::env::temp_dir().join(format!("ioswitch-shells-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let rc = dir.join("startup.sh");
        std::fs::write(&rc, bash_script(at, Some(&dir), &rc, None)).unwrap();
        let comspec = std::env::var_os("ComSpec").unwrap();
        let pwsh = crate::app::powershell()
            .expect("需要 PowerShell 7")
            .to_owned();
        let bash = crate::app::git_bash().expect("需要 Git Bash");
        // 每种 shell 怎么启动、怎么调用子程序。Git Bash 会把 /c 当成路径改写，所以写成 //c
        let shells: [(&str, Command, &str, &str); 3] = [
            (
                "PowerShell",
                {
                    let mut command = Command::new(&pwsh);
                    let mut script = powershell_script(at, Some(&dir), None);
                    script.push_str("cmd.exe /d /c cd\ncmd.exe /d /c set\n");
                    command.args(["-NoProfile", "-NonInteractive", "-EncodedCommand"]);
                    command.arg(encode_command(&script));
                    command
                },
                "",
                "PowerShell 7",
            ),
            (
                "Cmd",
                {
                    let mut command = Command::new(&comspec);
                    command
                        .args(["/d", "/k"])
                        .arg(cmd_script(at, Some(&dir), "ioswitch-test"));
                    command
                },
                "cmd.exe /d /c cd\r\ncmd.exe /d /c set\r\nexit\r\n",
                "Microsoft Windows",
            ),
            (
                "Git Bash",
                {
                    let mut command = Command::new(&bash);
                    command.arg("--rcfile").arg(unix_path(&rc)).arg("-i");
                    command
                },
                "cmd.exe //d //c cd\ncmd.exe //d //c set\nexit\n",
                "GNU bash",
            ),
        ];
        for (name, mut command, input, banner) in shells {
            let mut child = command
                .env("HTTP_PROXY", "http://wrong.invalid:1")
                .env("ALL_PROXY", "socks5://wrong.invalid:2")
                .env("npm_config_proxy", "http://wrong.invalid:3")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap_or_else(|error| panic!("{name} 打不开：{error}"));
            child
                .stdin
                .take()
                .unwrap()
                .write_all(input.as_bytes())
                .unwrap();
            let output = child.wait_with_output().unwrap();
            let text = String::from_utf8_lossy(&output.stdout);
            let lines: Vec<&str> = text.lines().map(str::trim).collect();
            let value = |key: &str| {
                lines.iter().find_map(|line| {
                    let (name, value) = line.split_once('=')?;
                    name.eq_ignore_ascii_case(key).then_some(value)
                })
            };
            for (key, expected) in [
                ("http_proxy", proxy),
                ("https_proxy", proxy),
                ("no_proxy", "localhost,127.0.0.1"),
                ("NODE_USE_ENV_PROXY", "1"),
            ] {
                assert_eq!(value(key), Some(expected), "{name} 的子进程里 {key} 不对");
            }
            for key in ["all_proxy", "npm_config_proxy"] {
                assert_eq!(value(key), None, "{name} 没有清掉 {key}");
            }
            // 临时目录可能是 RUNNER~1 这样的短名，cd 打印长名，按实际文件夹比较
            let place = std::fs::canonicalize(&dir).unwrap();
            assert!(
                lines
                    .iter()
                    .any(|line| std::path::Path::new(line).is_absolute()
                        && std::fs::canonicalize(line).is_ok_and(|path| path == place)),
                "{name} 没有在指定目录打开"
            );
            let first = lines.iter().find(|line| !line.is_empty()).copied();
            assert!(
                first.is_some_and(|line| line.starts_with(banner)),
                "{name} 第一行应是版本，实际是 {first:?}"
            );
        }
        assert!(!rc.exists(), "bash 的启动文件没有删掉");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bash_script_clears_both_cases_and_reports_pid() {
        let at = Endpoint {
            proxy_port: 7890,
            controller_port: 0,
            core_pid: 0,
        };
        let dir = std::path::Path::new(r"C:\it's");
        let (rc, report, cancel) = (dir.join("t.sh"), dir.join("t.pid"), dir.join("t.cancel"));
        let script = bash_script(at, Some(dir), &rc, Some((&report, &cancel)));
        assert!(script.contains(" all_proxy ALL_PROXY "));
        assert!(script.contains(" http_proxy HTTP_PROXY "));
        assert!(script.contains("export http_proxy='http://127.0.0.1:7890'"));
        assert!(script.contains(r"cd 'C:/it'\''s'"));
        assert!(script.contains(r"cat /proc/$$/winpid > 'C:/it'\''s/t.tmp' && mv"));
        assert!(script.contains(r"rm -f 'C:/it'\''s/t.sh'"));
    }

    #[test]
    fn terminal_command_is_utf16_base64() {
        assert_eq!(encode_command("ab"), "YQBiAA==");
        assert_eq!(encode_command("a"), "YQA=");
        assert_eq!(encode_command("终"), "yH4=");
    }

    #[test]
    fn terminal_script_sets_proxy_and_reports_pid() {
        let at = Endpoint {
            proxy_port: 7890,
            controller_port: 0,
            core_pid: 0,
        };
        let dir = std::path::Path::new(r"C:\a'b");
        let (report, cancel) = (dir.join("t.pid"), dir.join("t.cancel"));
        let script = powershell_script(at, Some(dir), Some((&report, &cancel)));
        assert!(script.contains("$env:http_proxy = 'http://127.0.0.1:7890'"));
        assert!(script.contains("$env:NODE_USE_ENV_PROXY = '1'"));
        assert!(script.contains("'all_proxy'"));
        assert!(script.contains(r"[IO.File]::Move('C:\a''b\t.tmp', 'C:\a''b\t.pid')"));
        assert!(script.contains(r"Set-Location -LiteralPath 'C:\a''b'"));
        assert!(script.ends_with(super::POWERSHELL_BANNER));
        assert!(!script.contains(';'), "wt.exe 会把分号当成命令分隔符");
    }

    #[test]
    fn host_puts_command_where_asked() {
        let host = |args: &[&str]| Host {
            program: "t.exe".into(),
            args: args.iter().map(|arg| (*arg).into()).collect(),
        };
        let command = || vec!["pwsh".into(), "-NoExit".into()];
        assert_eq!(
            host(&["start", "--", "{command}", "--x"]).args(command()),
            ["start", "--", "pwsh", "-NoExit", "--x"]
        );
        assert_eq!(host(&["-e"]).args(command()), ["-e", "pwsh", "-NoExit"]);
        assert_eq!(host(&[]).args(command()), ["pwsh", "-NoExit"]);
    }

    #[test]
    fn download_diagnostics_keep_only_the_failure_class() {
        for (message, class) in [
            (
                "Get https://example.invalid/token: context deadline exceeded",
                "request_timeout",
            ),
            ("context deadline exceeded", "body_timeout"),
            (
                "context deadline exceeded (Client.Timeout or context cancellation while reading body)",
                "body_timeout",
            ),
            (
                "Get https://example.invalid/token: net/http: TLS handshake timeout",
                "tls_timeout",
            ),
            (
                "Get https://example.invalid/token: x509: certificate signed by unknown authority",
                "certificate",
            ),
            ("429 Too Many Requests", "http_429"),
            ("yaml: line 2: secret", "parse"),
            ("token=secret", "unknown"),
        ] {
            let line = format!(
                "level=error msg=\"[Provider] profile-provider-1 pull error: {message}\"\n"
            );
            let mut out = vec![];
            write_provider_log(line.as_bytes(), &mut out, None);
            let safe = String::from_utf8(out).unwrap();
            assert!(safe.contains(&format!("class={class}")));
            assert!(
                !safe.contains("token")
                    && !safe.contains("example.invalid")
                    && !safe.contains("secret")
            );
        }
    }

    #[test]
    fn provider_log_filters_download_errors_and_keeps_dns_and_routes() {
        let lines = concat!(
            "level=error msg=\"Get https://example.invalid/private-path?token=secret: EOF\"\n",
            "level=warning msg=\"[Provider] parse error with private-contents\"\n",
            "[TCP] --> 1.1.1.1:443 using profile-proxy\n",
            "[DNS] resolve example.test A from https://1.1.1.1/dns-query\n"
        );
        let mut log = vec![];
        write_provider_log(lines.as_bytes(), &mut log, None);
        let log = String::from_utf8(log).unwrap();
        assert!(!log.contains("private") && !log.contains("secret"));
        assert!(log.contains("订阅更新异常"));
        assert!(log.contains("using profile-proxy") && log.contains("https://1.1.1.1/dns-query"));
    }

    #[test]
    fn canonical_proxy_type_matches_mihomo_runtime_names() {
        for (configured, runtime) in [
            ("socks5", "Socks5"),
            ("http", "Http"),
            ("ss", "Shadowsocks"),
            ("vmess", "Vmess"),
            ("vless", "Vless"),
            ("trojan", "Trojan"),
            ("wireguard", "WireGuard"),
            ("hysteria2", "Hysteria2"),
            ("anytls", "AnyTLS"),
        ] {
            assert_eq!(
                canonical_proxy_type(configured),
                canonical_proxy_type(runtime),
                "{configured} / {runtime}"
            );
        }
    }

    #[test]
    fn direct_and_unknown_proxy_types_are_not_accepted() {
        for kind in [
            "direct", "Direct", "reject", "Reject", "fallback", "unknown",
        ] {
            assert!(canonical_proxy_type(kind).is_none(), "{kind}");
        }
    }

    #[test]
    fn percent_encodes_dns_query_name() {
        assert_eq!(percent_encode("registry.npmjs.org"), "registry.npmjs.org");
        assert_eq!(percent_encode("a b.test"), "a%20b.test");
        assert_eq!(percent_encode("x&y=1"), "x%26y%3D1");
    }
}
