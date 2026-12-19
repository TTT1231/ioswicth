//! 桌面应用的档案管理和前端调用的 Tauri 命令。

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    net::Ipv4Addr,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
#[cfg(not(feature = "desktop-e2e"))]
use tauri::Manager as _;
use tauri::{AppHandle, State, WebviewWindow};
use tauri_plugin_dialog::DialogExt;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use crate::{
    badge,
    network::{
        self, App, Host, Manager, Profile, Settings, State as NetworkState, Status, clash, latency,
    },
    proxies::{Importable, Loaded, Proxy, ProxyInfo, Verge},
};

#[derive(Clone, Serialize)]
pub struct AppEntry {
    pub id: String,
    pub name: String,
    pub available: bool,
    pub reason: Option<String>,
}

/// 档案有自己的名字和身份。节点只是它当前的网络出口，可以随时更换。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedProfile {
    pub id: String,
    pub name: String,
    /// 节点来自哪个代理
    pub proxy: String,
    pub node: String,
    /// 激活成功过。之后打开软件时自动启动，不再要求激活
    #[serde(default)]
    pub activated: bool,
}

#[derive(Clone, Serialize)]
pub struct Snapshot {
    pub manager: NetworkState,
    pub profiles: Vec<SavedProfile>,
    /// 正在使用的档案。停止后仍指向它，方便再次激活
    pub current: Option<String>,
    pub proxies: Vec<ProxyInfo>,
    pub importable: Vec<Importable>,
    pub core_file: String,
    pub core_available: bool,
    pub apps: Vec<AppEntry>,
    /// 打开软件后正在自动启动上次的档案
    pub resuming: bool,
    /// 设置页的终端，顺序和“终端”菜单一致
    pub shells: Vec<ShellSettings>,
    /// 从托盘退出前先确认
    pub confirm_quit: bool,
}

struct AppTarget {
    id: &'static str,
    name: &'static str,
    app: Option<App>,
    reason: Option<String>,
}

impl AppTarget {
    fn available(id: &'static str, name: &'static str, app: App) -> Self {
        Self {
            id,
            name,
            app: Some(app),
            reason: None,
        }
    }

    fn missing(id: &'static str, name: &'static str, reason: &str) -> Self {
        Self {
            id,
            name,
            app: None,
            reason: Some(reason.into()),
        }
    }

    fn info(&self) -> AppEntry {
        AppEntry {
            id: self.id.into(),
            name: self.name.into(),
            available: self.app.is_some(),
            reason: self.reason.clone(),
        }
    }
}

pub struct Core {
    pub(crate) manager: Manager,
    pub(crate) data_dir: PathBuf,
    pub(crate) clash_dir: Option<PathBuf>,
    pub(crate) download_timeout: Duration,
    pub(crate) log_file: PathBuf,
    pub(crate) profiles_file: PathBuf,
    core_file: PathBuf,
    apps: Vec<AppTarget>,
    /// Windows Terminal 的 wt.exe
    windows_terminal: Option<PathBuf>,
    /// 启动档案和更新它的节点互斥。需要同时持有时先锁它，再锁 `inner`
    pub(crate) line: Mutex<()>,
    pub(crate) inner: Mutex<Inner>,
}

pub(crate) struct Inner {
    pub saved: Saved,
    pub loaded: HashMap<String, Loaded>,
    pub verge: Verge,
    /// 内核正在使用的线路，没有运行时为空
    pub active: Option<Line>,
    /// 正在下载的代理
    pub updating: HashSet<String>,
    pub delays: HashMap<String, BTreeMap<String, Option<u32>>>,
    /// 正在测延迟的代理
    pub measuring: HashMap<String, Measuring>,
    resuming: bool,
}

/// `all` 为假时只在测档案正在用的那个节点
pub(crate) struct Measuring {
    pub run: Arc<latency::Run>,
    pub all: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Line {
    pub proxy: String,
    pub node: String,
}

impl Line {
    fn of(profile: &SavedProfile) -> Self {
        Self {
            proxy: profile.proxy.clone(),
            node: profile.node.clone(),
        }
    }

    /// 出口记录的键。不同代理里的同名节点分开记录
    fn key(&self) -> String {
        format!("{}/{}", self.proxy, self.node)
    }
}

/// 核对过的出口。节点参数变了以后 IP 可以跟着变
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SavedExit {
    ip: Ipv4Addr,
    print: String,
}

/// `exits` 按代理和节点记录出口，多个档案用同一节点时共用一条
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Saved {
    #[serde(default)]
    pub profiles: Vec<SavedProfile>,
    #[serde(default)]
    pub current: Option<String>,
    #[serde(default)]
    pub proxies: Vec<Proxy>,
    #[serde(default)]
    pub exits: HashMap<String, SavedExit>,
    /// 已经有过代理。第一次打开时的自动导入只做一次
    #[serde(default)]
    pub seeded: bool,
    /// 用户对各个终端的设置。没设过的项自动选
    #[serde(default, skip_serializing_if = "ShellChoice::is_default")]
    pub powershell: ShellChoice,
    #[serde(default, skip_serializing_if = "ShellChoice::is_default")]
    pub cmd: ShellChoice,
    #[serde(default, skip_serializing_if = "ShellChoice::is_default")]
    pub git_bash: ShellChoice,
    /// 退出时勾了“不再提醒”，从托盘退出不再确认
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub quiet_quit: bool,
}

/// 设置页和“终端”菜单里的终端
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ShellId {
    Powershell,
    Cmd,
    GitBash,
}

impl ShellId {
    const ALL: [Self; 3] = [Self::Powershell, Self::Cmd, Self::GitBash];

    /// 和 `AppTarget` 的 id 相同
    fn id(self) -> &'static str {
        match self {
            Self::Powershell => "powershell",
            Self::Cmd => "cmd",
            Self::GitBash => "git-bash",
        }
    }

    fn of(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|shell| shell.id() == id)
    }

    /// 标签页标题和设置页的名字
    fn title(self) -> &'static str {
        match self {
            Self::Powershell => "PowerShell",
            Self::Cmd => "Cmd",
            Self::GitBash => "Git Bash",
        }
    }

    fn kind(self) -> network::Shell {
        match self {
            Self::Powershell => network::Shell::PowerShell,
            Self::Cmd => network::Shell::Cmd,
            Self::GitBash => network::Shell::Bash,
        }
    }
}

/// 终端在哪种窗口里打开
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Window {
    WindowsTerminal,
    Console,
    /// 用户自己选的终端程序
    Custom,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellChoice {
    /// shell 本体，例如 pwsh.exe
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<Window>,
    /// 选“其他”时的终端程序和它的参数，参数里用 `{command}` 代表要运行的命令
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub terminal_args: String,
}

impl ShellChoice {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// 界面上显示的设置，没设过的项是自动选的结果
#[derive(Clone, Serialize)]
pub struct ShellSettings {
    pub id: ShellId,
    pub name: &'static str,
    /// 找不到时为空
    pub program: String,
    pub window: Window,
    /// 找到了 Windows Terminal
    pub windows_terminal: bool,
    pub terminal: String,
    pub terminal_args: String,
}

/// 设置页每次只改其中几项
#[derive(Deserialize)]
pub struct ShellPatch {
    shell: ShellId,
    program: Option<String>,
    window: Option<Window>,
    terminal: Option<String>,
    terminal_args: Option<String>,
}

impl Saved {
    /// 文件损坏时另存一份再从空白开始，避免后续保存覆盖原有档案
    fn load(file: &Path) -> Self {
        let Ok(text) = fs::read_to_string(file) else {
            return Self::default();
        };
        serde_json::from_str(&text).unwrap_or_else(|_| {
            let _ = fs::copy(file, file.with_extension("json.bad"));
            Self::default()
        })
    }

    pub fn save(&self, file: &Path) -> Result<(), String> {
        let text = serde_json::to_string_pretty(self).map_err(|error| error.to_string())?;
        let temp = file.with_extension("json.tmp");
        fs::write(&temp, text)
            .and_then(|()| fs::rename(&temp, file))
            .map_err(|error| format!("无法保存档案：{error}"))
    }

    fn find(&self, id: &str) -> Result<&SavedProfile, String> {
        self.profiles
            .iter()
            .find(|profile| profile.id == id)
            .ok_or_else(|| "这个档案已经不存在".into())
    }

    fn shell(&self, shell: ShellId) -> &ShellChoice {
        match shell {
            ShellId::Powershell => &self.powershell,
            ShellId::Cmd => &self.cmd,
            ShellId::GitBash => &self.git_bash,
        }
    }

    fn shell_mut(&mut self, shell: ShellId) -> &mut ShellChoice {
        match shell {
            ShellId::Powershell => &mut self.powershell,
            ShellId::Cmd => &mut self.cmd,
            ShellId::GitBash => &mut self.git_bash,
        }
    }

    fn find_mut(&mut self, id: &str) -> Result<&mut SavedProfile, String> {
        self.profiles
            .iter_mut()
            .find(|profile| profile.id == id)
            .ok_or_else(|| "这个档案已经不存在".into())
    }

    pub fn proxy(&self, id: &str) -> Result<&Proxy, String> {
        self.proxies
            .iter()
            .find(|proxy| proxy.id == id)
            .ok_or_else(|| "这个代理已经不存在".into())
    }

    pub fn proxy_mut(&mut self, id: &str) -> Result<&mut Proxy, String> {
        self.proxies
            .iter_mut()
            .find(|proxy| proxy.id == id)
            .ok_or_else(|| "这个代理已经不存在".into())
    }

    /// 打开软件时应当自动启动的档案
    fn resumable(&self) -> Option<&SavedProfile> {
        self.find(self.current.as_deref()?)
            .ok()
            .filter(|profile| profile.activated)
    }

    /// 去掉首尾空白，核对长度和重名。`id` 是正在改名的档案
    fn check_name(&self, name: &str, id: Option<&str>) -> Result<String, String> {
        let name = name.trim();
        if name.is_empty() || name.chars().count() > 30 || name.chars().any(char::is_control) {
            return Err("档案名需要 1 到 30 个字符".into());
        }
        if self
            .profiles
            .iter()
            .any(|profile| profile.name == name && Some(profile.id.as_str()) != id)
        {
            return Err(format!("档案“{name}”已存在，换个名字"));
        }
        Ok(name.into())
    }
}

impl Core {
    pub fn new(app: &AppHandle) -> Result<Arc<Self>, String> {
        #[cfg(not(feature = "desktop-e2e"))]
        let (data_dir, default, clash_dir) = (
            app.path()
                .app_local_data_dir()
                .map_err(|error| error.to_string())?,
            std::env::var_os("IOSWITCH_SETTING").map(PathBuf::from),
            clash::data_dir(),
        );
        #[cfg(feature = "desktop-e2e")]
        let (data_dir, default, clash_dir) = (crate::fixture::directory(app)?, None, None);
        fs::create_dir_all(data_dir.join("logs")).map_err(|error| error.to_string())?;
        let log_file = data_dir.join("logs").join("mihomo.log");
        let runtime_dir = data_dir.join("mihomo");
        // 旧版本的运行目录和日志。目录里可能留有密钥
        let _ = fs::remove_dir_all(data_dir.join("runtime"));
        if !log_file.exists() {
            let _ = fs::rename(log_file.with_file_name("core.log"), &log_file);
        }
        let core_file = find_core();
        let mut settings = Settings::new(core_file, runtime_dir, log_file);
        settings.timeout = Duration::from_secs(15);
        settings.hide_console = cfg!(feature = "desktop-e2e");
        let core = Self::open(data_dir, default, clash_dir, settings)?;
        #[cfg(feature = "desktop-e2e")]
        let core = {
            let mut core = core;
            let state = Arc::get_mut(&mut core).ok_or("验收环境初始化失败")?;
            if let Some(app) = state
                .apps
                .iter_mut()
                .find(|app| app.id == "powershell")
                .and_then(|target| target.app.as_mut())
            {
                app.args = crate::fixture::shell_args()?;
            }
            core
        };
        Ok(core)
    }

    /// 不依赖 Tauri，测试也从这里创建。`default` 是开发时第一次打开要导入的文件
    pub fn open(
        data_dir: PathBuf,
        default: Option<PathBuf>,
        clash_dir: Option<PathBuf>,
        settings: Settings,
    ) -> Result<Arc<Self>, String> {
        let log_file = settings.log_file.clone();
        let profiles_file = data_dir.join("profiles.json");
        let saved = Saved::load(&profiles_file);
        let resuming = saved.resumable().is_some();
        // 上次测延迟时被强制结束，目录里可能留有凭据
        let _ = fs::remove_dir_all(latency::root(&settings));
        let core = Arc::new(Self {
            clash_dir,
            download_timeout: settings.download_timeout,
            profiles_file,
            core_file: settings.core.clone(),
            log_file,
            data_dir,
            apps: app_targets(),
            windows_terminal: windows_terminal(),
            line: Mutex::new(()),
            inner: Mutex::new(Inner {
                saved,
                loaded: HashMap::new(),
                verge: Verge::default(),
                active: None,
                updating: HashSet::new(),
                delays: HashMap::new(),
                measuring: HashMap::new(),
                resuming,
            }),
            manager: Manager::new(settings),
        });
        {
            let mut inner = lock(&core.inner);
            let proxies = inner.saved.proxies.clone();
            for proxy in proxies {
                let loaded = core.load_proxy(&proxy);
                inner.loaded.insert(proxy.id, loaded);
            }
        }
        core.sync_proxies();
        core.seed_proxies(default.as_deref());
        core.update_known_proxies();
        Ok(core)
    }

    /// 原生调用方可以在同一档案的受管环境中执行命令，不向 WebView 暴露此接口。
    pub fn network(&self) -> &Manager {
        &self.manager
    }

    fn update_known_proxies(&self) {
        self.manager
            .update_known_proxies(network::known_proxy_ports(&self.proxy_ports()));
    }

    pub fn snapshot(&self) -> Snapshot {
        self.sync_proxies();
        self.record_exit();
        let mut manager = self.manager.state();
        let inner = lock(&self.inner);
        let current = inner.active.as_ref().map(|line| line.proxy.clone());
        if let Some(proxy) = current.and_then(|id| inner.saved.proxy(&id).ok()) {
            for sub in manager.subscriptions.iter_mut().filter(|sub| sub.managed) {
                sub.interval = proxy.interval_minutes.saturating_mul(60);
                sub.updated = proxy.updated;
                sub.failure = proxy.failure.clone();
            }
        }
        Snapshot {
            manager,
            proxies: self.proxy_infos(&inner),
            importable: Self::importable(&inner),
            core_file: self.core_file.display().to_string(),
            core_available: self.core_file.is_file(),
            profiles: inner.saved.profiles.clone(),
            current: inner.saved.current.clone(),
            apps: self
                .apps
                .iter()
                .map(|target| self.app_info(target, &inner.saved))
                .collect(),
            resuming: inner.resuming,
            shells: ShellId::ALL
                .map(|shell| self.shell_settings(shell, inner.saved.shell(shell)))
                .to_vec(),
            confirm_quit: !inner.saved.quiet_quit,
        }
    }

    pub fn confirm_quit(&self) -> bool {
        !lock(&self.inner).saved.quiet_quit
    }

    pub fn set_confirm_quit(&self, on: bool) -> Result<(), String> {
        let mut inner = lock(&self.inner);
        if inner.saved.quiet_quit != on {
            return Ok(());
        }
        let mut saved = inner.saved.clone();
        saved.quiet_quit = !on;
        saved.save(&self.profiles_file)?;
        inner.saved = saved;
        Ok(())
    }

    /// 用户选了终端的位置就算可用，找不到等打开时再说
    fn app_info(&self, target: &AppTarget, saved: &Saved) -> AppEntry {
        let mut info = target.info();
        if ShellId::of(target.id).is_some_and(|shell| saved.shell(shell).program.is_some()) {
            info.available = true;
            info.reason = None;
        }
        info
    }

    fn shell_program(&self, shell: ShellId, choice: &ShellChoice) -> Option<PathBuf> {
        choice.program.clone().or_else(|| {
            self.apps
                .iter()
                .find(|target| target.id == shell.id())
                .and_then(|target| target.app.as_ref())
                .map(|app| app.program.clone())
        })
    }

    fn window(&self, choice: &ShellChoice) -> Window {
        choice.window.unwrap_or(if self.windows_terminal.is_some() {
            Window::WindowsTerminal
        } else {
            Window::Console
        })
    }

    fn shell_settings(&self, shell: ShellId, choice: &ShellChoice) -> ShellSettings {
        let shown = |path: Option<&PathBuf>| path.map(|path| path.display().to_string());
        ShellSettings {
            id: shell,
            name: shell.title(),
            program: shown(self.shell_program(shell, choice).as_ref()).unwrap_or_default(),
            window: self.window(choice),
            windows_terminal: self.windows_terminal.is_some(),
            terminal: shown(choice.terminal.as_ref()).unwrap_or_default(),
            terminal_args: choice.terminal_args.clone(),
        }
    }

    pub fn set_shell(&self, patch: ShellPatch) -> Result<(), String> {
        let mut inner = lock(&self.inner);
        let mut choice = inner.saved.shell(patch.shell).clone();
        if let Some(program) = patch.program {
            choice.program = Some(existing(&program)?);
        }
        if let Some(terminal) = patch.terminal {
            choice.terminal = Some(existing(&terminal)?);
        }
        if let Some(args) = patch.terminal_args {
            choice.terminal_args = args.trim().into();
        }
        if let Some(window) = patch.window {
            if window == Window::WindowsTerminal && self.windows_terminal.is_none() {
                return Err("没有找到 Windows Terminal，可以从微软商店安装".into());
            }
            if window == Window::Custom && choice.terminal.is_none() {
                return Err("先选择终端程序".into());
            }
            choice.window = Some(window);
        }
        let mut saved = inner.saved.clone();
        *saved.shell_mut(patch.shell) = choice;
        saved.save(&self.profiles_file)?;
        inner.saved = saved;
        Ok(())
    }

    /// 按设置打开终端
    fn launch_shell(&self, shell: ShellId, target: &AppTarget) -> Result<u32, String> {
        let (choice, node) = {
            let inner = lock(&self.inner);
            let node = inner.active.as_ref().map(|line| line.node.clone());
            (inner.saved.shell(shell).clone(), node)
        };
        let mut app = target.app.clone().unwrap_or_else(|| App {
            name: target.name.into(),
            program: PathBuf::new(),
            args: default_args(shell),
            cwd: None,
            console: true,
        });
        app.program = self.shell_program(shell, &choice).ok_or_else(|| {
            let gap = if target.name.is_ascii() { " " } else { "" };
            format!("没有找到{gap}{}，请在设置里选择它的位置", target.name)
        })?;
        existing(&app.program.to_string_lossy())?;
        let host = match self.window(&choice) {
            Window::Console => None,
            Window::WindowsTerminal => Some(Host {
                program: self
                    .windows_terminal
                    .clone()
                    .ok_or("没有找到 Windows Terminal，请在设置里换一种窗口")?,
                args: terminal_args(shell, &app.program, node.as_deref()),
            }),
            Window::Custom => {
                let program = choice.terminal.clone().ok_or("先在设置里选择终端程序")?;
                existing(&program.to_string_lossy())?;
                Some(Host {
                    program,
                    args: split_args(&choice.terminal_args),
                })
            }
        };
        // 默认在用户目录打开，以后改成可以设置
        if app.cwd.is_none() {
            app.cwd = std::env::var_os("USERPROFILE").map(PathBuf::from);
        }
        self.manager
            .launch_terminal(
                &app,
                shell.kind(),
                host.as_ref(),
                node.as_deref().map(badge::prompt).as_deref(),
            )
            .map_err(|error| error.to_string())
    }

    /// 新建档案只保存，不启动内核。没有档案在运行时把它设为当前档案
    pub fn create_profile(&self, name: &str, proxy: &str, node: &str) -> Result<String, String> {
        let running = self.is_running();
        let (id, source) = {
            let mut inner = lock(&self.inner);
            let source = inner.find_node(proxy, node)?;
            let mut saved = inner.saved.clone();
            let id = new_run_id();
            let name = saved.check_name(name, None)?;
            saved.profiles.push(SavedProfile {
                id: id.clone(),
                name,
                proxy: proxy.into(),
                node: node.into(),
                activated: false,
            });
            if !running {
                saved.current = Some(id.clone());
            }
            saved.save(&self.profiles_file)?;
            inner.saved = saved;
            (id, source)
        };
        self.save_base(&id, &source, node);
        Ok(id)
    }

    pub fn rename_profile(&self, id: &str, name: &str) -> Result<(), String> {
        let mut inner = lock(&self.inner);
        let mut saved = inner.saved.clone();
        let name = saved.check_name(name, Some(id))?;
        saved.find_mut(id)?.name = name;
        saved.save(&self.profiles_file)?;
        inner.saved = saved;
        Ok(())
    }

    /// 删除正在使用的档案时先停止它
    pub fn delete_profile(&self, id: &str) -> Result<(), String> {
        let current = {
            let inner = lock(&self.inner);
            inner.saved.find(id)?;
            inner.saved.current.as_deref() == Some(id)
        };
        if current {
            self.stop()?;
        }
        let mut inner = lock(&self.inner);
        let mut saved = inner.saved.clone();
        saved.profiles.retain(|profile| profile.id != id);
        if current {
            saved.current = None;
        }
        saved.save(&self.profiles_file)?;
        inner.saved = saved;
        self.manager.forget(id);
        Ok(())
    }

    /// 选好节点就留一份底稿，之后来源变了也能激活。解析不了时留到激活时再报错
    fn save_base(&self, id: &str, proxy: &Proxy, node: &str) {
        if let Ok(chain) = self.resolve(proxy, node) {
            let _ = self.manager.save_base(id, &chain);
        }
    }

    /// 更换档案的代理和节点。档案正在使用时会停掉应用，用新线路重新启动内核
    pub fn set_line(&self, id: &str, proxy: &str, node: &str) -> Result<(), String> {
        let live = matches!(
            self.manager.state().status,
            Status::Running | Status::Failed
        );
        let current = lock(&self.inner).saved.current.as_deref() == Some(id);
        if live && current {
            return self.start(id, Some((proxy, node)));
        }
        let source = {
            let mut inner = lock(&self.inner);
            let source = inner.find_node(proxy, node)?;
            let mut saved = inner.saved.clone();
            let target = saved.find_mut(id)?;
            target.proxy = proxy.into();
            target.node = node.into();
            saved.save(&self.profiles_file)?;
            inner.saved = saved;
            source
        };
        self.manager.reset_line(id);
        self.save_base(id, &source, node);
        Ok(())
    }

    /// 激活档案，使用它当前选择的节点
    pub fn activate(&self, id: &str) -> Result<(), String> {
        self.start(id, None)
    }

    /// 打开软件后启动上次使用的档案。只启动激活过的，失败时页面显示原因并可重试
    pub fn resume(&self) {
        let target = lock(&self.inner).saved.resumable().cloned();
        if let Some(profile) = target
            && let Err(error) = self.start(&profile.id, None)
        {
            self.manager.report_failure(&profile.name, error);
        }
        lock(&self.inner).resuming = false;
    }

    /// 正在运行的受管应用，用于退出前提醒
    pub fn running_apps(&self) -> Vec<String> {
        let mut apps = self.manager.state().apps;
        apps.sort_unstable();
        apps.dedup();
        apps
    }

    fn is_running(&self) -> bool {
        matches!(
            self.manager.state().status,
            Status::Running | Status::Starting
        )
    }

    fn start(&self, id: &str, line: Option<(&str, &str)>) -> Result<(), String> {
        let _line = lock(&self.line);
        self.sync_proxies();
        self.record_exit();
        let saved = lock(&self.inner).saved.clone();
        let mut target = saved.find(id)?.clone();
        if let Some((proxy, node)) = line {
            target.proxy = proxy.into();
            target.node = node.into();
        }
        // 先确认线路能解析，再动正在运行的环境和已保存的节点。
        // 代理能解析就用最新内容，解析不了时用档案自己的底稿
        let live = saved
            .proxy(&target.proxy)
            .and_then(|proxy| self.resolve(proxy, &target.node));
        let (live, problem) = match live {
            Ok(chain) => (Some(chain), None),
            Err(error) if line.is_some() => return Err(error),
            Err(error) => (None, Some(error)),
        };
        if Line::of(&target) != Line::of(saved.find(id)?) {
            self.manager.reset_line(id);
        }
        let chain = self
            .manager
            .line(id, &target.node, live)
            .ok_or_else(|| problem.unwrap_or_else(|| format!("找不到节点“{}”", target.node)))?;
        self.update_known_proxies();
        {
            let mut inner = lock(&self.inner);
            let mut saved = inner.saved.clone();
            // 解析期间代理可能刚被删掉
            saved.proxy(&target.proxy)?;
            let profile = saved.find_mut(id)?;
            profile.proxy = target.proxy.clone();
            profile.node = target.node.clone();
            saved.current = Some(id.into());
            saved.save(&self.profiles_file)?;
            inner.saved = saved;
            inner.active = None;
        }
        let key = Line::of(&target).key();
        let print = chain.first().map(|hop| clash::fingerprint(&hop.node));
        let profile = Profile {
            id: target.id.clone(),
            name: target.name.clone(),
            chain,
            // 出口节点的参数变过，就不再要求 IP 与记录一致
            exit_ip: saved
                .exits
                .get(&key)
                .filter(|exit| Some(&exit.print) == print.as_ref())
                .map(|exit| exit.ip),
            lan: vec![],
        };
        self.manager
            .activate(&profile, &[])
            .map_err(|e| e.to_string())?;
        let mut inner = lock(&self.inner);
        let exit = self
            .manager
            .exit()
            .ok_or_else(|| "激活后没有记录出口 IP".to_string())?;
        let exit = SavedExit {
            ip: exit.ip,
            print: exit.print,
        };
        inner.saved.exits.insert(key, exit);
        inner.active = Some(Line::of(&target));
        if let Ok(profile) = inner.saved.find_mut(id) {
            profile.activated = true;
        }
        let _ = inner.saved.save(&self.profiles_file);
        Ok(())
    }

    /// 订阅更新可能让出口 IP 跟着变，把内核核对过的结果记下来
    pub(crate) fn record_exit(&self) {
        let mut inner = lock(&self.inner);
        let (Some(line), Some(exit)) = (&inner.active, self.manager.exit()) else {
            return;
        };
        if inner.saved.current.as_ref() != Some(&exit.profile) {
            return;
        }
        let key = line.key();
        let exit = SavedExit {
            ip: exit.ip,
            print: exit.print,
        };
        if inner.saved.exits.get(&key) != Some(&exit) {
            inner.saved.exits.insert(key, exit);
            let _ = inner.saved.save(&self.profiles_file);
        }
    }

    /// 立即更新当前线路用到的订阅。由谁下载就交给谁更新
    pub fn refresh_subscription(&self) -> Result<(), String> {
        let subs = self.manager.state().subscriptions;
        let proxy = lock(&self.inner)
            .active
            .as_ref()
            .map(|line| line.proxy.clone());
        if subs.iter().any(|sub| sub.managed)
            && let Some(id) = proxy
        {
            self.update_proxy(&id)?;
            if subs.iter().all(|sub| sub.managed) {
                return Ok(());
            }
        }
        self.manager
            .refresh_subscriptions()
            .map_err(|error| error.to_string())
    }

    /// 重新检查当前出口和 DNS 的地区，不影响正在运行的应用
    pub fn recheck(&self) -> Result<(), String> {
        self.manager.recheck().map_err(|error| error.to_string())
    }

    pub fn stop(&self) -> Result<(), String> {
        self.record_exit();
        let result = self.manager.stop().map_err(|error| error.to_string());
        lock(&self.inner).active = None;
        result
    }

    pub fn shutdown(&self) {
        self.stop_measuring();
        self.record_exit();
        self.manager.shutdown();
    }

    pub fn launch(&self, id: &str) -> Result<u32, String> {
        let target = self
            .apps
            .iter()
            .find(|target| target.id == id)
            .ok_or_else(|| format!("未知应用 {id}"))?;
        if let Some(shell) = ShellId::of(id) {
            return self.launch_shell(shell, target);
        }
        let app = target
            .app
            .as_ref()
            .ok_or_else(|| target.reason.clone().unwrap_or_else(|| "应用不可用".into()))?;
        self.manager.launch(app).map_err(|error| error.to_string())
    }
}

static RUN_SEQ: AtomicU64 = AtomicU64::new(1);

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn new_run_id() -> String {
    format!("{}-{}", now_ms(), RUN_SEQ.fetch_add(1, Ordering::Relaxed))
}

impl Inner {
    /// 确认代理里有这个节点，返回代理
    fn find_node(&self, proxy: &str, node: &str) -> Result<Proxy, String> {
        let found = self.saved.proxy(proxy)?;
        let nodes = self.loaded.get(proxy).map(|loaded| &loaded.nodes);
        if !nodes.is_some_and(|nodes| nodes.iter().any(|item| item.name == node)) {
            return Err(format!("“{}”里没有节点“{node}”", found.name));
        }
        Ok(found.clone())
    }
}

fn find_core() -> PathBuf {
    let current = std::env::current_exe().ok();
    if let Some(dir) = current.as_ref().and_then(|path| path.parent()) {
        for name in ["mihomo.exe", "mihomo-x86_64-pc-windows-msvc.exe"] {
            let path = dir.join(name);
            if path.is_file() {
                return path;
            }
        }
    }
    if let Some(path) = std::env::var_os("IOSWITCH_MIHOMO") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return path;
        }
    }
    current
        .and_then(|path| path.parent().map(|dir| dir.join("mihomo.exe")))
        .unwrap_or_else(|| PathBuf::from("mihomo.exe"))
}

/// 桌面和命令行验收共用同一个 PowerShell 安装。
pub fn powershell() -> Option<&'static Path> {
    static PATH: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    PATH.get_or_init(|| {
        find_store_app("Microsoft.PowerShell", &["pwsh.exe"]).or_else(|| find_on_path("pwsh"))
    })
    .as_deref()
}

fn app_targets() -> Vec<AppTarget> {
    let mut targets = vec![];
    let shells: [(ShellId, &str, Option<PathBuf>, &str); 3] = [
        (
            ShellId::Powershell,
            "PowerShell 7",
            powershell().map(Path::to_owned),
            "找不到 pwsh",
        ),
        (ShellId::Cmd, "Cmd", cmd(), "找不到 cmd"),
        (ShellId::GitBash, "Git Bash", git_bash(), "找不到 Git Bash"),
    ];
    for (shell, name, program, missing) in shells {
        let id = shell.id();
        targets.push(match program {
            Some(program) => AppTarget::available(
                id,
                name,
                App {
                    name: name.into(),
                    program,
                    args: default_args(shell),
                    cwd: None,
                    console: true,
                },
            ),
            None => AppTarget::missing(id, name, missing),
        });
    }
    // 桌面客户端的界面流量通常不读取代理环境变量，完成接入和实测前不提供启动入口。
    for (id, name) in [
        ("chatgpt", "ChatGPT"),
        ("codex", "Codex"),
        ("claude", "Claude"),
    ] {
        targets.push(AppTarget::missing(id, name, "下期支持"));
    }
    targets
}

fn default_args(shell: ShellId) -> Vec<String> {
    match shell {
        ShellId::Powershell => vec!["-NoLogo".into(), "-NoExit".into()],
        ShellId::Cmd | ShellId::GitBash => vec![],
    }
}

fn cmd() -> Option<PathBuf> {
    let path = std::env::var_os("ComSpec")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\cmd.exe"));
    path.is_file().then_some(path)
}

/// Git for Windows 的 bin\bash.exe。它会设好 Git Bash 的环境再启动真正的 bash。
/// 从 PATH 里的 git.exe 往上找安装目录，找不到再看默认安装位置
pub fn git_bash() -> Option<PathBuf> {
    let from_path = find_on_path("git").into_iter().flat_map(|git| {
        git.ancestors()
            .skip(1)
            .take(3)
            .map(Path::to_owned)
            .collect::<Vec<_>>()
    });
    let defaults = ["ProgramFiles", "LOCALAPPDATA"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(|dir| {
            let dir = PathBuf::from(dir);
            if dir.ends_with("Local") {
                dir.join(r"Programs\Git")
            } else {
                dir.join("Git")
            }
        });
    from_path
        .chain(defaults)
        .map(|root| root.join(r"bin\bash.exe"))
        .find(|bash| bash.is_file())
}

/// 用户选的程序要存在。商店应用的快捷方式不能当普通文件读，只核对它在
fn existing(path: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(path.trim().trim_matches('"'));
    if path.as_os_str().is_empty() || fs::symlink_metadata(&path).is_err() {
        return Err(format!("找不到 {}", path.display()));
    }
    Ok(path)
}

/// 按空格分开参数，双引号里的空格不分
fn split_args(text: &str) -> Vec<String> {
    let mut args = vec![];
    let mut current = String::new();
    let mut quoted = false;
    let mut started = false;
    for char in text.chars() {
        match char {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            char if char.is_whitespace() && !quoted => {
                if started {
                    args.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            char => {
                current.push(char);
                started = true;
            }
        }
    }
    if started {
        args.push(current);
    }
    args
}

/// Windows Terminal 的参数。带上它自带的配置，标签页才有对应的图标和配色；
/// 用户删掉了这个配置时 Windows Terminal 会改用默认配置，照样能打开。
/// 受管终端的标签页标题带上节点名，和自己新开的标签页区分开
fn terminal_args(shell: ShellId, program: &Path, node: Option<&str>) -> Vec<String> {
    let name = program
        .file_name()
        .map(|name| name.to_string_lossy().to_lowercase());
    let profile = match (shell, name.as_deref()) {
        (ShellId::Powershell, Some("pwsh.exe")) => Some("{574e775e-4f2a-5b96-ac1e-a2962a402336}"),
        (ShellId::Powershell, Some("powershell.exe")) => {
            Some("{61c54bbd-c2c6-5271-96e7-009a87ff44bf}")
        }
        (ShellId::Cmd, Some("cmd.exe")) => Some("{0caa0dad-35be-5f56-a8ff-afceeeaa6101}"),
        // Git for Windows 安装时加的配置
        (ShellId::GitBash, Some("bash.exe")) => Some("{2ece5bfe-50ed-5f3a-ab87-5cd4baafed2b}"),
        _ => None,
    };
    let title = match node.map(badge::title).filter(|node| !node.is_empty()) {
        Some(node) => format!("{} {node}", shell.title()),
        None => shell.title().into(),
    };
    let mut args = vec!["-w", "new"];
    if let Some(profile) = profile {
        args.extend(["-p", profile]);
    }
    // shell 的提示符会改写标题，例如 Git Bash 改成当前目录，固定用终端名
    args.extend([
        "--title",
        &title,
        "--suppressApplicationTitle",
        "--",
        Host::COMMAND,
    ]);
    args.into_iter().map(String::from).collect()
}

/// 商店版的 wt.exe 是应用执行别名，不能当普通文件读，只核对它存在
fn windows_terminal() -> Option<PathBuf> {
    let alias =
        PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join(r"Microsoft\WindowsApps\wt.exe");
    fs::symlink_metadata(&alias).is_ok().then_some(alias)
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&paths) {
        for suffix in [".exe", ".cmd", ".bat", ""] {
            let candidate = dir.join(format!("{name}{suffix}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn find_store_app(prefix: &str, parts: &[&str]) -> Option<PathBuf> {
    let script = format!(
        "(Get-AppxPackage -Name {} | Sort-Object Version -Descending | Select-Object -First 1).InstallLocation",
        ps_quote(prefix)
    );
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let location = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if location.is_empty() {
        return None;
    }
    let exe = parts
        .iter()
        .fold(PathBuf::from(location), |path, part| path.join(part));
    exe.is_file().then_some(exe)
}

fn ps_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[tauri::command]
pub fn snapshot(core: State<'_, Arc<Core>>) -> Snapshot {
    core.snapshot()
}

async fn blocking<T: Send + 'static>(
    core: State<'_, Arc<Core>>,
    run: impl FnOnce(&Core) -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    let core = core.inner().clone();
    tauri::async_runtime::spawn_blocking(move || run(&core))
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
pub async fn create_profile(
    core: State<'_, Arc<Core>>,
    name: String,
    proxy: String,
    node: String,
) -> Result<String, String> {
    blocking(core, move |core| core.create_profile(&name, &proxy, &node)).await
}

#[tauri::command]
pub fn rename_profile(core: State<'_, Arc<Core>>, id: String, name: String) -> Result<(), String> {
    core.rename_profile(&id, &name)
}

#[tauri::command]
pub async fn delete_profile(core: State<'_, Arc<Core>>, id: String) -> Result<(), String> {
    blocking(core, move |core| core.delete_profile(&id)).await
}

#[tauri::command]
pub async fn set_line(
    core: State<'_, Arc<Core>>,
    id: String,
    proxy: String,
    node: String,
) -> Result<(), String> {
    blocking(core, move |core| core.set_line(&id, &proxy, &node)).await
}

#[tauri::command]
pub async fn import_proxies(
    core: State<'_, Arc<Core>>,
    uids: Vec<String>,
    address: String,
) -> Result<Vec<String>, String> {
    blocking(core, move |core| core.import_proxies(&uids, &address)).await
}

/// 网页的文件输入框拿不到完整路径，所以用系统对话框
#[tauri::command]
pub async fn pick_file(window: WebviewWindow) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let file = window
            .dialog()
            .file()
            .set_parent(&window)
            .add_filter("YAML", &["yaml", "yml"])
            .blocking_pick_file()?;
        Some(file.into_path().ok()?.display().to_string())
    })
    .await
    .map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn save_proxy(
    core: State<'_, Arc<Core>>,
    id: String,
    name: String,
    auto_update: bool,
    interval_minutes: u32,
) -> Result<(), String> {
    blocking(core, move |core| {
        core.save_proxy(&id, &name, auto_update, interval_minutes)
    })
    .await
}

#[tauri::command]
pub async fn delete_proxy(core: State<'_, Arc<Core>>, id: String) -> Result<(), String> {
    blocking(core, move |core| core.delete_proxy(&id)).await
}

#[tauri::command]
pub async fn update_proxy(core: State<'_, Arc<Core>>, id: String) -> Result<(), String> {
    blocking(core, move |core| core.update_proxy(&id)).await
}

/// 确认框里点了“退出”。勾了“不再提醒”时先记下，记不下也照常退出
#[tauri::command]
pub fn quit(app: tauri::AppHandle, core: State<'_, Arc<Core>>, remember: bool) {
    if remember {
        let _ = core.set_confirm_quit(false);
    }
    app.exit(0);
}

#[tauri::command]
pub fn set_confirm_quit(core: State<'_, Arc<Core>>, on: bool) -> Result<(), String> {
    core.set_confirm_quit(on)
}

/// 只启动测试，结果从快照里逐个读取。给了 `node` 时只测这一个
#[tauri::command]
pub fn test_proxy(
    core: State<'_, Arc<Core>>,
    id: String,
    node: Option<String>,
) -> Result<(), String> {
    match node {
        Some(node) => core.test_node(&id, &node),
        None => core.test_proxy(&id),
    }
}

/// 只开始检查，结果从快照里读取
#[tauri::command]
pub fn recheck(core: State<'_, Arc<Core>>) -> Result<(), String> {
    core.recheck()
}

#[tauri::command]
pub async fn refresh_subscription(core: State<'_, Arc<Core>>) -> Result<(), String> {
    blocking(core, Core::refresh_subscription).await
}

#[tauri::command]
pub async fn activate(core: State<'_, Arc<Core>>, id: String) -> Result<(), String> {
    blocking(core, move |core| core.activate(&id)).await
}

/// Windows Terminal 第一次打开要等它报告进程，不能挡住界面
#[tauri::command]
pub async fn launch_app(core: State<'_, Arc<Core>>, id: String) -> Result<u32, String> {
    blocking(core, move |core| core.launch(&id)).await
}

#[tauri::command]
pub fn set_shell(core: State<'_, Arc<Core>>, patch: ShellPatch) -> Result<(), String> {
    core.set_shell(patch)
}

/// 选 PowerShell 或终端程序的位置
#[tauri::command]
pub async fn pick_program(window: WebviewWindow) -> Result<Option<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let file = window
            .dialog()
            .file()
            .set_parent(&window)
            .add_filter("程序", &["exe"])
            .blocking_pick_file()?;
        Some(file.into_path().ok()?.display().to_string())
    })
    .await
    .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{ShellId, split_args, terminal_args};

    #[test]
    fn windows_terminal_uses_its_own_profiles() {
        let args = terminal_args(ShellId::Powershell, Path::new(r"C:\Apps\PWSH.EXE"), None);
        assert_eq!(args[2..4], ["-p", "{574e775e-4f2a-5b96-ac1e-a2962a402336}"]);
        assert_eq!(args.last().map(String::as_str), Some("{command}"));
        let args = terminal_args(
            ShellId::Cmd,
            Path::new(r"C:\Windows\System32\cmd.exe"),
            None,
        );
        assert_eq!(args[2..4], ["-p", "{0caa0dad-35be-5f56-a8ff-afceeeaa6101}"]);
        assert!(args.contains(&"Cmd".into()));
        let args = terminal_args(ShellId::Powershell, Path::new("nu.exe"), None);
        assert!(!args.contains(&"-p".into()));
    }

    #[test]
    fn windows_terminal_tab_shows_node() {
        let args = terminal_args(
            ShellId::Powershell,
            Path::new("pwsh.exe"),
            Some("🇺🇸 美国01"),
        );
        assert!(args.contains(&"PowerShell 美国01".into()));
    }

    #[test]
    fn terminal_args_keep_quoted_spaces() {
        assert_eq!(
            split_args("start -- {command}"),
            ["start", "--", "{command}"]
        );
        assert_eq!(
            split_args(r#"  --title "My Shell"  -e {command} "" "#),
            ["--title", "My Shell", "-e", "{command}", ""]
        );
        assert!(split_args("   ").is_empty());
    }
}
