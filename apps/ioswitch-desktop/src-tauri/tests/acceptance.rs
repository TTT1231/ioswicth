//! 本机网络验收。使用真实的 Mihomo，其余服务由 support/mock.mjs 模拟。
//! 运行前设置 IOSWITCH_MIHOMO，缺少内核时测试失败，不跳过。
//! 用 `pnpm test:rust` 运行。每个用例要用独立进程，直接用 cargo test 时必须加 `-- --test-threads=1`。
#![cfg(windows)]

use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use ioswitch_desktop_lib::{
    app::Core,
    network::{
        App, ControllerProbe, Endpoint, Error, Host, LanRule, Manager, Profile, Settings, Shell,
        Status, clash::ClashConfig, ipcheck, render,
    },
    proxies::ProxyInfo,
};
use serde_json::Value as Json;
use serde_yaml_ng::Value as Yaml;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

const EXIT: &str = "203.0.113.24";
const NONE: [u32; 0] = [];
const TELEMETRY: [&str; 4] = [
    "http-intake.logs.datadoghq.com",
    "browser-intake-datadoghq.com",
    "o1.ingest.sentry.io",
    "static.cloudflareinsights.com",
];
/// 订阅地址里的路径和 token，以及跳转后的 token，编码前后都算
const ADDRESS_SECRETS: [&str; 7] = [
    "airport-secret",
    "abc%2B1",
    "abc+1",
    "moved%2B1",
    "moved+1",
    "令牌",
    "%E4%BB%A4%E7%89%8C",
];
type SecretCase = (fn() -> String, Option<(u16, u16)>);

fn core() -> PathBuf {
    let path = PathBuf::from(std::env::var("IOSWITCH_MIHOMO").expect("未设置 IOSWITCH_MIHOMO"));
    assert!(path.is_file(), "找不到内核 {}", path.display());
    path
}

/// 所有模拟服务共用一张自签证书，返回 (目录, DER)。
/// 目录按测试进程隔离，避免并行运行验收测试时互相覆盖证书和私钥。
fn cert() -> &'static (PathBuf, Vec<u8>) {
    static CERT: OnceLock<(PathBuf, Vec<u8>)> = OnceLock::new();
    CERT.get_or_init(|| {
        let dir =
            PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("cert-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let key = rcgen::generate_simple_self_signed(vec![
            "exit.test".into(),
            "1.1.1.1".into(),
            "8.8.8.8".into(),
        ])
        .unwrap();
        fs::write(dir.join("cert.pem"), key.cert.pem()).unwrap();
        fs::write(dir.join("key.pem"), key.signing_key.serialize_pem()).unwrap();
        (dir, key.cert.der().to_vec())
    })
}

/// 本机的内网地址，用来模拟局域网设备
fn lan_ip() -> Ipv4Addr {
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.connect("192.168.0.1:9").unwrap();
    match socket.local_addr().unwrap().ip() {
        std::net::IpAddr::V4(ip) if ip.is_private() => ip,
        ip => panic!("需要一个内网 IPv4 地址，当前是 {ip}"),
    }
}

struct World {
    mock: Child,
    ports: Json,
    dir: PathBuf,
    settings: Settings,
}

impl World {
    fn new() -> Self {
        Self::with_lan(None)
    }

    fn with_lan(lan: Option<Ipv4Addr>) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ioswitch-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        // 进程号会重复使用，被中断的测试可能留下同名目录和旧密钥
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut mock = Command::new("node")
            .arg(support("mock.mjs"))
            .arg(&cert().0)
            .args(lan.map(|ip| ip.to_string()))
            .stdout(Stdio::piped())
            .spawn()
            .expect("需要 node");
        let mut line = String::new();
        BufReader::new(mock.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let ports: Json = serde_json::from_str(&line).expect("模拟服务没有启动");

        let mut settings = Settings::new(core(), dir.join("run"), dir.join("core.log"));
        settings.exit_url = "https://exit.test/ip".into();
        settings.exit_ca = Some(cert().1.clone());
        settings.hide_console = true;
        settings.nameservers = ["1.1.1.1", "8.8.8.8"]
            .map(|ip| format!("https://{ip}/dns-query#profile-proxy&skip-cert-verify=true"))
            .to_vec();
        settings.system_dns = vec![format!("udp://127.0.0.1:{}", ports["dns"])];
        settings.timeout = Duration::from_secs(3);
        // 出口检查会经节点发请求，只在专门的用例里打开，免得干扰其他用例核对的请求
        settings.ip_check = None;
        Self {
            mock,
            ports,
            dir,
            settings,
        }
    }

    fn port(&self, name: &str) -> u16 {
        self.ports[name].as_u64().unwrap() as u16
    }

    fn profile(&self, name: &str) -> Profile {
        let node = format!(
            "{{name: 出口, type: socks5, server: 127.0.0.1, port: {}}}",
            self.port("socks")
        );
        Profile {
            id: name.into(),
            name: name.into(),
            chain: vec![serde_yaml_ng::from_str::<Yaml>(&node).unwrap().into()],
            exit_ip: Some(EXIT.parse().unwrap()),
            lan: vec![],
        }
    }

    /// 修改模拟服务的行为，返回到目前为止收到的请求
    fn control(&self, query: &str) -> Json {
        let (_, body) = curl(&[
            "--noproxy",
            "*",
            &format!("http://127.0.0.1:{}/?{query}", self.port("control")),
        ]);
        serde_json::from_str(&body).expect("模拟服务没有响应")
    }

    fn saw(&self, kind: &str, text: &str) -> bool {
        self.control("")[kind]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x.as_str().unwrap().contains(text))
    }

    fn app(&self, name: &str) -> App {
        App {
            name: name.into(),
            program: "node".into(),
            args: vec![
                support("app.mjs").display().to_string(),
                self.dir.join(name).display().to_string(),
            ],
            cwd: None,
            console: false,
        }
    }

    /// 读取模拟应用和它的子进程写下的记录
    fn app_dumps(&self, name: &str) -> [Json; 2] {
        ["json", "child.json"].map(|suffix| {
            let path = self.dir.join(format!("{name}.{suffix}"));
            let mut found = None;
            wait(|| {
                found = fs::read_to_string(&path)
                    .ok()
                    .and_then(|text| serde_json::from_str(&text).ok());
                found.is_some()
            });
            found.unwrap_or_else(|| panic!("模拟应用没有启动：{}", path.display()))
        })
    }

    /// 最近一次启动的档案目录
    fn run_dir(&self) -> PathBuf {
        fs::read_dir(&self.settings.runtime_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .max_by_key(|dir| {
                fs::metadata(dir.join("active.yaml"))
                    .and_then(|meta| meta.modified())
                    .ok()
            })
            .unwrap()
    }

    /// 只有核对通过的档案才保存控制信息，激活失败时不应出现
    fn controller_saved(&self) -> bool {
        fs::read_dir(&self.settings.runtime_dir).is_ok_and(|mut dirs| {
            dirs.any(|dir| dir.unwrap().path().join("mihomo-controller.json").exists())
        })
    }

    fn running_config(&self) -> Yaml {
        serde_yaml_ng::from_str(&fs::read_to_string(self.run_dir().join("active.yaml")).unwrap())
            .unwrap()
    }

    fn secret(&self) -> String {
        self.running_config()["secret"].as_str().unwrap().into()
    }

    /// 经 Listener 请求，返回响应和本次新增的内核日志
    fn rejected(&self, at: Endpoint, url: &str, target: &str) {
        let read = || fs::read_to_string(&self.settings.log_file).unwrap();
        let before = read().len();
        let (code, body) = via(at, url);
        assert!(
            !matches!(code.as_bytes()[0], b'2' | b'4'),
            "{url} 没有被拒绝：{code} {body}"
        );
        assert!(body.is_empty(), "{url} 返回了内容：{body}");
        let hit = wait(|| {
            read()[before..]
                .lines()
                .any(|line| line.contains(target) && line.contains("REJECT"))
        });
        assert!(hit, "{url} 失败了（{code}），但不是规则拒绝的：{}", read());
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.mock.kill();
        let _ = self.mock.wait();
        remove(&self.dir);
    }
}

/// 进程刚退出时文件可能还被占用，删一次会留下一半。目录里有环境变量，不能留在本机
fn remove(dir: &Path) {
    let gone = wait(|| {
        let _ = fs::remove_dir_all(dir);
        !dir.exists()
    });
    // 测试已经失败时保留原来的错误
    assert!(
        gone || thread::panicking(),
        "临时目录没有删掉：{}",
        dir.display()
    );
}

fn support(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/support")
        .join(name)
}

fn wait(mut done: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        if done() {
            return true;
        }
        thread::sleep(Duration::from_millis(100));
    }
    false
}

/// 返回 (状态码, 响应体)，连接失败时状态码为 000
fn curl(args: &[&str]) -> (String, String) {
    let output = Command::new("curl.exe")
        .args(["-s", "-k", "-m", "8", "-w", "\n%{http_code}"])
        .args(args)
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("all_proxy")
        .env_remove("no_proxy")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let (body, code) = text.rsplit_once('\n').unwrap();
    (code.into(), body.into())
}

fn via(at: Endpoint, url: &str) -> (String, String) {
    curl(&[
        "--noproxy",
        "",
        "-x",
        &format!("http://127.0.0.1:{}", at.proxy_port),
        url,
    ])
}

fn controller(port: u16, path: &str, secret: Option<&str>) -> (String, Json) {
    let url = format!("http://127.0.0.1:{port}{path}");
    let auth = format!("Authorization: Bearer {}", secret.unwrap_or_default());
    let mut args = vec!["--noproxy", "*", &url];
    if secret.is_some() {
        args.extend(["-H", &auth]);
    }
    let (code, body) = curl(&args);
    (code, serde_json::from_str(&body).unwrap_or_default())
}

/// 用 netstat 独立核对监听者，返回 (本地地址, PID)
fn listeners() -> Vec<(String, u32)> {
    let output = Command::new("netstat")
        .args(["-ano", "-p", "TCP"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let cells: Vec<_> = line.split_whitespace().collect();
            (cells.len() == 5 && cells[2] == "0.0.0.0:0")
                .then(|| (cells[1].into(), cells[4].parse().unwrap()))
        })
        .collect()
}

fn processes() -> System {
    let mut system = System::new();
    system.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_cmd(UpdateKind::Always),
    );
    system
}

/// 进程退出后还会在系统的进程列表里短暂停留，所以要问系统它是否真的结束
/// 看到进程活着后一直持有它的句柄，否则它退出后进程号会被别的程序重用，误判成还活着
fn alive(pid: u32) -> bool {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::{
        Foundation::WAIT_TIMEOUT,
        System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject},
    };
    static SEEN: Mutex<BTreeMap<u32, OwnedHandle>> = Mutex::new(BTreeMap::new());
    let mut seen = SEEN.lock().unwrap();
    // SAFETY: 句柄检查后交给 OwnedHandle，只查询状态
    unsafe {
        let running =
            |process: &OwnedHandle| WaitForSingleObject(process.as_raw_handle(), 0) == WAIT_TIMEOUT;
        if let Some(process) = seen.get(&pid) {
            return running(process);
        }
        let process = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if process.is_null() {
            return false;
        }
        let process = OwnedHandle::from_raw_handle(process);
        let running = running(&process);
        if running {
            seen.insert(pid, process);
        }
        running
    }
}

/// 由本测试进程启动、仍在运行的内核
fn cores() -> Vec<u32> {
    let me = Pid::from_u32(std::process::id());
    let name = core().file_name().unwrap().to_owned();
    let system = processes();
    let owned = system
        .processes()
        .values()
        .filter(|p| p.parent() == Some(me) && p.name() == name);
    owned
        .map(|p| p.pid().as_u32())
        .filter(|pid| alive(*pid))
        .collect()
}

fn pid(dump: &Json) -> u32 {
    dump["pid"].as_u64().unwrap() as u32
}

fn activate(manager: &Manager, profile: &Profile, apps: &[App]) -> Endpoint {
    manager
        .activate(profile, apps)
        .unwrap_or_else(|e| panic!("激活失败：{e}"))
}

/// 出口检查访问模拟服务。四个网站、IPLeak 都换成 exit.test 上的路径
fn check_plan() -> ipcheck::Plan {
    let trace = |site: &str| format!("https://exit.test/trace/{site}");
    ipcheck::Plan {
        claude: vec![trace("claude.ai"), trace("api.anthropic.com")],
        chatgpt: vec![trace("chatgpt.com"), trace("api.openai.com")],
        dns: "https://exit.test/dnsdetection/{name}".into(),
        geo: "https://exit.test/json/{ip}".into(),
        gap: Duration::ZERO,
    }
}

/// 等检查结束，返回结果
fn settled(manager: &Manager) -> ipcheck::IpCheck {
    let mut found = None;
    wait(|| {
        found = manager
            .state()
            .ip_check
            .filter(|check| check.status != ipcheck::Status::Checking);
        found.is_some()
    });
    found.expect("出口检查没有结束")
}

fn check_item<'a>(check: &'a ipcheck::IpCheck, name: &str) -> &'a ipcheck::Item {
    check
        .items
        .iter()
        .find(|item| item.name == name)
        .unwrap_or_else(|| panic!("检查结果里没有{name}：{check:?}"))
}

fn sub_rules(config: &Yaml) -> Vec<String> {
    let rules = config["sub-rules"]["ioswitch-profile"]
        .as_sequence()
        .unwrap();
    rules.iter().map(|x| x.as_str().unwrap().into()).collect()
}

/// 从运行配置的回连拒绝规则里取出端口列表
fn reject_ports(config: &Yaml) -> Vec<u16> {
    let rule = sub_rules(config)
        .into_iter()
        .find(|rule| rule.contains("DST-PORT,") && rule.contains("DOMAIN,localhost"))
        .expect("缺少回连拒绝规则");
    let start = rule.find("DST-PORT,").unwrap() + "DST-PORT,".len();
    let end = start + rule[start..].find(')').unwrap();
    let mut ports: Vec<u16> = rule[start..end]
        .split('/')
        .map(|port| port.parse().unwrap())
        .collect();
    ports.sort_unstable();
    ports
}

/// 生成只含一个出口节点的档案，其余字段与默认 socks5 档案一致
fn node_profile(name: &str, kind: &str, port: u16) -> Profile {
    let node = format!("{{name: 出口, type: {kind}, server: 127.0.0.1, port: {port}}}");
    Profile {
        id: name.into(),
        name: name.into(),
        chain: vec![serde_yaml_ng::from_str::<Yaml>(&node).unwrap().into()],
        exit_ip: None,
        lan: vec![],
    }
}

fn subscription_profile(world: &World, name: &str, interval: u32, seed: bool) -> Profile {
    let file = world.dir.join("source.yaml");
    let source = format!(
        r#"
proxies:
  - {{name: SOCKS, type: socks5, server: 127.0.0.1, port: {}, dialer-proxy: relay}}
  - {{name: HTTP, type: http, server: 127.0.0.1, port: {}, dialer-proxy: relay}}
proxy-providers:
  selected:
    type: http
    url: http://127.0.0.1:{}/private-test-path
    path: ./original.yaml
    interval: {interval}
    proxy: DIRECT
    health-check: {{enable: true, url: http://127.0.0.1:{}/unrelated, interval: 1}}
  unused: {{type: http, url: http://127.0.0.1:{}/unused, interval: 1, proxy: DIRECT}}
proxy-groups:
  - {{name: relay, type: select, use: [selected], filter: '^中转 04$', empty-fallback: REJECT}}
rules: ['MATCH,DIRECT']
"#,
        world.port("socks"),
        world.port("http"),
        world.port("subscription"),
        world.port("subscription"),
        world.port("subscription"),
    );
    fs::write(&file, source).unwrap();
    if seed {
        let cache = format!(
            "proxies:\n  - {{name: 中转 04, type: http, server: 127.0.0.1, port: {}}}\n",
            world.port("relay_a")
        );
        fs::write(world.dir.join("original.yaml"), cache).unwrap();
    }
    let config = ClashConfig::load(&file, world.dir.clone()).unwrap();
    Profile {
        id: name.into(),
        name: name.into(),
        chain: config.chain(name).unwrap(),
        exit_ip: Some(EXIT.parse().unwrap()),
        lan: vec![],
    }
}

#[test]
fn subscription_preserves_schedule_and_only_the_selected_chain() {
    let world = World::new();
    let profile = subscription_profile(&world, "SOCKS", 86400, true);
    let text = render(&world.settings, &profile, 17991, 17990, &"ab".repeat(32)).unwrap();
    let cfg: Yaml = serde_yaml_ng::from_str(&text).unwrap();
    let providers = cfg
        .get("proxy-providers")
        .and_then(Yaml::as_mapping)
        .expect("自动更新订阅在导入后丢失");
    assert_eq!(providers.len(), 1);
    let (id, provider) = providers.iter().next().unwrap();
    assert_eq!(provider["type"], "http");
    assert_eq!(provider["interval"], 86400);
    assert_eq!(provider["proxy"], "DIRECT");
    assert!(
        provider["url"]
            .as_str()
            .unwrap()
            .ends_with("/private-test-path")
    );
    assert!(
        provider["path"]
            .as_str()
            .unwrap()
            .starts_with("./providers/")
    );
    assert!(provider.get("health-check").is_none());
    assert_eq!(provider["override"]["ip-version"], "ipv4");
    assert_eq!(provider["override"]["udp"], false);
    assert_eq!(cfg["proxies"].as_sequence().unwrap().len(), 1);
    assert_eq!(cfg["proxies"][0]["dialer-proxy"], "profile-relay-1");
    let group = &cfg["proxy-groups"][0];
    assert_eq!(group["name"], "profile-relay-1");
    assert_eq!(group["use"][0], *id);
    assert_eq!(group["empty-fallback"], "REJECT");
    assert_eq!(
        cfg["sub-rules"]["ioswitch-profile"]
            .as_sequence()
            .unwrap()
            .last()
            .unwrap(),
        "MATCH,profile-proxy"
    );
    assert!(
        cfg["dns"]["nameserver"]
            .as_sequence()
            .unwrap()
            .iter()
            .all(|v| v.as_str().unwrap().contains("#profile-proxy"))
    );
}

fn wait_for_subscription(world: &World, state: &str) {
    let before = world.control(&format!("subscription={state}"));
    let count = before["subscription"].as_array().unwrap().len();
    assert!(
        wait(|| {
            let events = world.control("");
            events["subscription"].as_array().unwrap()[count..]
                .iter()
                .any(|v| v == state)
        }),
        "未收到周期订阅请求 {state}"
    );
}

fn assert_subscription_route(world: &World, at: Endpoint, isp: &str, relay: &str, host: &str) {
    let before = world.control("")["relay"].as_array().unwrap().len();
    let (code, body) = via(at, &format!("http://{host}/"));
    assert_eq!(code, "200", "{host}");
    assert_eq!(body, "via-upstream");
    let events = world.control("");
    let hops = &events["relay"].as_array().unwrap()[before..];
    let expected = format!("{relay} 127.0.0.1:{}", world.port(isp));
    assert!(
        !hops.is_empty() && hops.iter().all(|item| item == &expected),
        "{host} 中转错误 {hops:?}"
    );
    assert!(world.saw(isp, &format!("{host}:80")));
    assert!(!world.saw("dns", host));
}

fn assert_chain_blocked(world: &World, at: Endpoint, host: &str) {
    let (code, body) = via(at, &format!("http://{host}/"));
    assert!(
        !code.starts_with('2') && body.is_empty(),
        "异常线路仍返回业务内容"
    );
    for kind in ["socks", "http", "dns", "direct"] {
        assert!(!world.saw(kind, host), "阻断时 {kind} 收到了 {host}");
    }
}

#[test]
fn subscription_live_updates_keep_isp_and_doh_on_chain() {
    for (name, isp) in [("SOCKS", "socks"), ("HTTP", "http")] {
        let world = World::new();
        let manager = Manager::new(world.settings.clone());
        let profile = subscription_profile(&world, name, 2, true);
        let original = world.dir.join("original.yaml");
        let saved = fs::read(&original).unwrap();
        let at = activate(&manager, &profile, &[]);
        assert_subscription_route(&world, at, isp, "a", "before.biz.test");
        wait_for_subscription(&world, "slow");
        assert_subscription_route(&world, at, isp, "a", "during.biz.test");
        world.control("subscription=b");
        let cfg = world.running_config();
        let provider = cfg["proxy-providers"]
            .as_mapping()
            .unwrap()
            .values()
            .next()
            .unwrap();
        let file = world.run_dir().join(provider["path"].as_str().unwrap());
        assert!(wait(|| fs::read_to_string(&file).is_ok_and(
            |data| data.contains(&world.port("relay_b").to_string())
        )));
        assert_subscription_route(&world, at, isp, "b", "after.biz.test");
        let before = world.control("")["relay"].as_array().unwrap().len();
        let domain = "refresh.doh.test";
        assert_eq!(dns_query(&world, at, domain).0, "200");
        assert!(world.saw("doh", domain) && !world.saw("dns", domain));
        assert!(world.saw(isp, "1.1.1.1:443") || world.saw(isp, "8.8.8.8:443"));
        let events = world.control("");
        let hops = &events["relay"].as_array().unwrap()[before..];
        assert!(!hops.is_empty() && hops.iter().all(|x| x.as_str().unwrap().starts_with("b ")));
        assert!(!world.saw("subscription", "unexpected"));
        let log = fs::read_to_string(&world.settings.log_file).unwrap();
        let direct: Vec<_> = log
            .lines()
            .filter(|line| line.contains("using DIRECT"))
            .collect();
        let sub = format!("127.0.0.1:{} ", world.port("subscription"));
        // 除了下载订阅，只有启动时的就绪检查会直连，目标也在本机
        assert!(direct.iter().any(|line| line.contains(&sub)), "{direct:?}");
        assert!(
            direct.iter().all(|line| line.contains("--> 127.0.0.1:")),
            "{direct:?}"
        );
        assert!(!log.contains("private-test-path"));
        manager.stop().unwrap();
        assert_eq!(fs::read(&original).unwrap(), saved);

        // 内核下载到的新节点留给下次启动，来源缓存较旧或已经不可用都不影响
        let server = |chain: Vec<ioswitch_desktop_lib::network::clash::Hop>| {
            assert_eq!(chain.len(), 2);
            chain[1].node["port"].as_u64().unwrap() as u16
        };
        for live in [Some(profile.chain.clone()), None] {
            let chain = manager.line(name, name, live).unwrap();
            assert_eq!(server(chain), world.port("relay_b"));
        }
        let base = fs::read_to_string(world.run_dir().join("config.yaml")).unwrap();
        assert!(!base.contains("secret") && !base.contains("unused") && !base.contains("MATCH"));
    }
}

#[test]
fn subscription_failure_never_bypasses_relay_or_switches_to_similar_name() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let profile = subscription_profile(&world, "SOCKS", 1, true);
    let at = activate(&manager, &profile, &[]);
    let now = || {
        controller(
            at.controller_port,
            "/proxies/profile-relay-1",
            Some(&world.secret()),
        )
        .1["now"]
            .clone()
    };
    assert_eq!(now(), "中转 04");
    for state in ["down", "broken", "reset"] {
        wait_for_subscription(&world, state);
        assert_subscription_route(&world, at, "socks", "a", &format!("{state}.biz.test"));
    }
    world.control("fail_relay=a");
    assert_chain_blocked(&world, at, "refused.biz.test");
    world.control("fail_relay=none");
    for state in ["missing", "direct"] {
        wait_for_subscription(&world, state);
        assert!(wait(|| now() == "REJECT"), "订阅状态 {state} 没有阻断");
        assert_chain_blocked(&world, at, &format!("{state}.biz.test"));
        let domain = format!("dns-{state}.biz.test");
        assert_eq!(dns_query(&world, at, &domain).0, "500");
        assert!(!world.saw("dns", &domain) && !world.saw("doh", &domain));
        assert!(!world.saw("socks", "1.1.1.1:443") && !world.saw("socks", "8.8.8.8:443"));
        wait_for_subscription(&world, "b");
        assert!(wait(|| now() == "中转 04"));
        assert_subscription_route(
            &world,
            at,
            "socks",
            "b",
            &format!("recover-{state}.biz.test"),
        );
    }
    assert!(
        !fs::read_to_string(&world.settings.log_file)
            .unwrap()
            .contains("private-test-path")
    );
    assert_eq!(manager.state().endpoint.unwrap().core_pid, at.core_pid);
}

/// 更新失败后沿用旧中转，旧中转随后端口关闭或失去响应时只能阻断，不能绕过中转或直连
fn assert_dead_relay_stays_blocked(name: &str, isp: &str, dead: &str) {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let at = activate(&manager, &subscription_profile(&world, name, 2, true), &[]);
    wait_for_subscription(&world, "reset");
    // 对照：更新失败后旧中转仍可用
    assert_subscription_route(&world, at, isp, "a", "alive.biz.test");

    world.control(dead);
    let before = world.control("");
    let offset = manager.log_offset();
    for url in ["http://dead.biz.test/", "https://dead-tls.biz.test/"] {
        let (code, body) = via(at, url);
        assert!(
            !code.starts_with('2') && body.is_empty(),
            "{name} {dead} {url}：{code} {body}"
        );
    }
    assert_eq!(dns_query(&world, at, "dead-dns.biz.test").0, "500");

    let after = world.control("");
    for kind in ["socks", "http", "doh", "dns", "direct"] {
        assert_eq!(
            after[kind], before[kind],
            "{name} {dead} 绕过中转到了 {kind}"
        );
    }
    let log = manager.log_since(offset);
    let download = format!("127.0.0.1:{} ", world.port("subscription"));
    assert!(log.contains("dead.biz.test") || log.contains("dead-tls.biz.test"));
    assert!(
        log.lines()
            .filter(|line| line.contains("using DIRECT"))
            .all(|line| line.contains(&download)),
        "{name} {dead} 出现订阅下载以外的直连"
    );
    // 线路不通只让请求失败，不结束应用和内核
    assert_eq!(manager.state().status, Status::Running);
}

// 每种组合要等请求超时，分开写才能并行
#[test]
fn subscription_dead_relay_closed_blocks_socks() {
    assert_dead_relay_stays_blocked("SOCKS", "socks", "close_relay=a");
}

#[test]
fn subscription_dead_relay_silent_blocks_socks() {
    assert_dead_relay_stays_blocked("SOCKS", "socks", "hang_relay=a");
}

#[test]
fn subscription_dead_relay_closed_blocks_http() {
    assert_dead_relay_stays_blocked("HTTP", "http", "close_relay=a");
}

#[test]
fn subscription_dead_relay_silent_blocks_http() {
    assert_dead_relay_stays_blocked("HTTP", "http", "hang_relay=a");
}

#[test]
fn subscription_status_reports_failure_until_next_success() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    activate(
        &manager,
        &subscription_profile(&world, "SOCKS", 1, true),
        &[],
    );
    let status = || manager.state().subscriptions.remove(0);
    let first = status();
    assert!(first.updated.is_some() && first.failure.is_none() && !first.missing);

    world.control("subscription=down");
    assert!(wait(|| status().failure.is_some()), "没有提示更新失败");
    assert_eq!(status().failure.unwrap().reason, "订阅网站故障");
    // 失败不停档案
    assert_eq!(manager.state().status, Status::Running);

    world.control("subscription=b");
    assert!(
        wait(|| status().failure.is_none()),
        "更新成功后提示没有消失"
    );
    assert!(status().updated > first.updated);

    world.control("subscription=missing");
    assert!(wait(|| status().missing), "没有提示指定节点消失");
    world.control("subscription=b");
    assert!(wait(|| !status().missing));

    manager.stop().unwrap();
    assert!(manager.state().subscriptions.is_empty());
    // 停止后仍能查到历史，且不含订阅地址
    let log =
        fs::read_to_string(world.settings.log_file.with_file_name("subscription.log")).unwrap();
    assert!(
        log.contains("更新失败 class=http_503") && log.contains("更新成功"),
        "{log}"
    );
    assert!(!log.contains("private-test-path"));
}

/// 机场的节点名常带括号、横线等符号，内核和底稿都要准确选中它
#[test]
fn subscription_matches_names_with_symbols() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let mut profile = subscription_profile(&world, "SOCKS", 86400, true);
    let name = "🇹🇼 [IPLC] 台湾-04 (3x) #1 & a~b|c";
    let cache = world.dir.join("original.yaml");
    let text = fs::read_to_string(&cache).unwrap();
    let similar = text.replace("中转 04", "'台湾-04 备用'");
    let similar = similar.trim_start_matches("proxies:\n");
    fs::write(
        &cache,
        text.replace("中转 04", &format!("'{name}'")) + similar,
    )
    .unwrap();
    let file = world.dir.join("source.yaml");
    let source = fs::read_to_string(&file).unwrap();
    fs::write(&file, source.replace("^中转 04$", "IPLC")).unwrap();
    let config = ClashConfig::load(&file, world.dir.clone()).unwrap();
    profile.chain = config.chain("SOCKS").unwrap();

    let at = activate(&manager, &profile, &[]);
    assert_subscription_route(&world, at, "socks", "a", "symbols.biz.test");
    manager.stop().unwrap();
    profile.chain = manager.line("SOCKS", "SOCKS", None).unwrap();
    let at = activate(&manager, &profile, &[]);
    assert_subscription_route(&world, at, "socks", "a", "restored.biz.test");
}

/// 机场给同名节点换了协议，刷新后按新协议使用，不用激活第二次
#[test]
fn subscription_protocol_change_activates_first_time() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let mut profile = expired_profile(&world);
    profile.chain[1].node["type"] = "socks5".into();
    world.control("subscription=b");
    let at = activate(&manager, &profile, &[]);
    assert_subscription_route(&world, at, "socks", "b", "protocol.biz.test");
}

#[test]
fn subscription_refreshes_in_place_without_stopping_apps() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    assert!(manager.refresh_subscriptions().is_err(), "没有档案时应拒绝");
    let profile = subscription_profile(&world, "SOCKS", 86400, true);
    let at = activate(&manager, &profile, &[world.app("app")]);
    let pids = world.app_dumps("app").map(|dump| pid(&dump));
    assert_subscription_route(&world, at, "socks", "a", "before.biz.test");

    world.control("subscription=reset");
    let error = manager.refresh_subscriptions().unwrap_err().to_string();
    assert!(
        error.contains("订阅更新失败") && !error.contains("private-test-path"),
        "{error}"
    );
    assert!(manager.state().subscriptions[0].failure.is_some());
    assert_subscription_route(&world, at, "socks", "a", "kept.biz.test");

    // 更新时正在进行的长连接不能断，例如 AI 正在流式回答
    let mut stream = Command::new("curl.exe")
        .args(["-s", "-N", "--noproxy", "", "-x"])
        .arg(format!("http://127.0.0.1:{}", at.proxy_port))
        .arg("http://long.test/slow")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut body = stream.stdout.take().unwrap();
    body.read_exact(&mut [0; 1]).unwrap();

    world.control("subscription=b");
    manager.refresh_subscriptions().unwrap();
    assert_subscription_route(&world, at, "socks", "b", "after.biz.test");
    // 模拟服务每 0.1 秒发一个字节，管道里不会有这么多存量
    body.read_exact(&mut [0; 30]).unwrap();
    assert!(stream.try_wait().unwrap().is_none(), "更新订阅断开了长连接");
    stream.kill().unwrap();
    stream.wait().unwrap();
    assert!(manager.state().subscriptions[0].failure.is_none());
    assert_eq!(manager.state().endpoint, Some(at));
    assert!(pids.iter().all(|pid| alive(*pid)), "更新订阅不应停止应用");
}

fn proxy(core: &Core, id: &str) -> ProxyInfo {
    let all = core.snapshot().proxies;
    all.into_iter().find(|it| it.id == id).expect("代理不见了")
}

fn import_file(core: &Core, file: &Path) -> String {
    let ids = core.import_proxies(&[], &file.display().to_string());
    ids.unwrap().remove(0)
}

fn node(name: &str, kind: &str, port: u16) -> String {
    format!("{{name: {name}, type: {kind}, server: 127.0.0.1, port: {port}}}")
}

fn proxies(nodes: &[String]) -> String {
    format!("proxies: [{}]", nodes.join(", "))
}

impl World {
    /// 没有 Clash Verge 时打开
    fn open(&self) -> Arc<Core> {
        Core::open(self.dir.clone(), None, None, self.settings.clone()).unwrap()
    }

    fn airport_url(&self) -> String {
        format!(
            "http://127.0.0.1:{}/airport-secret",
            self.port("subscription")
        )
    }

    /// 改变机场返回的内容
    fn airport(&self, body: &str) {
        let encoded: String = body.bytes().map(|byte| format!("%{byte:02X}")).collect();
        self.control(&format!("airport={encoded}"));
    }

    fn downloads(&self) -> usize {
        self.control("")["airport"].as_array().unwrap().len()
    }

    fn saved(&self) -> Json {
        serde_json::from_slice(&fs::read(self.dir.join("profiles.json")).unwrap()).unwrap()
    }

    /// 把代理的上次更新时间往前拨
    fn age(&self, minutes: u64) {
        let mut saved = self.saved();
        for proxy in saved["proxies"].as_array_mut().unwrap() {
            let at = proxy["updated"].as_u64().unwrap() - minutes * 60_000;
            proxy["updated"] = at.into();
        }
        fs::write(self.dir.join("profiles.json"), saved.to_string()).unwrap();
    }

    /// 凭据和订阅地址不能出现在日志里
    fn assert_logs_clean(&self) {
        for entry in fs::read_dir(&self.dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|it| it == "log") {
                let text = fs::read_to_string(&path).unwrap();
                assert_no_address(&text);
            }
        }
    }

    /// 机场收到的订阅请求，包括跳转前后的
    fn airport_requests(&self) -> Vec<Json> {
        let events = self.control("");
        events["airport_requests"].as_array().unwrap().clone()
    }

    fn proxy_folders(&self) -> usize {
        fs::read_dir(self.dir.join("proxies")).map_or(0, |dirs| dirs.count())
    }
}

fn assert_no_address(text: &str) {
    for secret in ADDRESS_SECRETS {
        assert!(!text.contains(secret), "出现了订阅地址 {secret}：{text}");
    }
}

fn assert_snapshot_clean(core: &Core) {
    assert_no_address(&serde_json::to_string(&core.snapshot()).unwrap());
}

#[test]
fn proxies_can_be_imported_renamed_and_deleted() {
    let world = World::new();
    let clash = world.dir.join("clash");
    fs::create_dir_all(clash.join("profiles")).unwrap();
    let write = |file: &str, text: &str| fs::write(clash.join(file), text).unwrap();
    let socks = world.port("socks");
    write(
        "profiles.yaml",
        &format!(
            "current: r
items:
  - {{uid: r, type: remote, name: 机场, file: r.yaml, url: '{0}', updated: 1796906178, extra: {{upload: 1, download: 2, total: 10, expire: 1824287356}}, option: {{update_interval: 60, allow_auto_update: false}}}}
  - {{uid: d, type: remote, name: 默认, file: r.yaml, url: '{0}'}}
  - {{uid: l, type: local, name: isp1.yml, file: l.yaml}}
  - {{uid: s, type: script, name: x, file: x.js}}
",
            world.airport_url()
        ),
    );
    write(
        "profiles/r.yaml",
        &proxies(&[node("香港", "socks5", socks), node("直连", "direct", 1)]),
    );
    // 依赖覆写里的策略组，没启用过就解析不了
    let needs_overlay =
        proxies(&[node("自建", "socks5", socks).replace('}', ", dialer-proxy: 组}")]);
    write("profiles/l.yaml", &needs_overlay);
    write(
        "clash-verge.yaml",
        &proxies(&[
            node("香港", "socks5", socks),
            node("自己加的", "http", world.port("http")),
        ]),
    );
    let core = Core::open(
        world.dir.clone(),
        None,
        Some(clash.clone()),
        world.settings.clone(),
    )
    .unwrap();

    // 第一次打开自动导入正在使用的，带入周期、流量和用户自己加的节点
    let first = core.snapshot().proxies.remove(0);
    assert_eq!((first.name.as_str(), first.kind), ("机场", "url"));
    assert_eq!(first.host.as_deref(), Some("127.0.0.1"));
    assert_eq!((first.auto_update, first.interval_minutes), (false, 60));
    assert_eq!(first.updated, Some(1796906178000));
    let usage = first.usage.as_ref().unwrap();
    assert_eq!((usage.used, usage.total), (3, 10));
    let names = |proxy: &ProxyInfo| -> Vec<String> {
        proxy.nodes.iter().map(|node| node.name.clone()).collect()
    };
    assert_eq!(names(&first), ["香港", "自己加的"]);

    let uids = ["d".to_string(), "l".to_string()];
    let ids = core.import_proxies(&uids, "").unwrap();
    let default = proxy(&core, &ids[0]);
    assert_eq!(
        (default.auto_update, default.interval_minutes),
        (true, 1440)
    );
    let local = proxy(&core, &ids[1]);
    assert_eq!((local.name.as_str(), local.kind), ("isp1", "file"));
    assert!(core.snapshot().importable.is_empty());
    assert!(core.import_proxies(&uids, "").is_err(), "不能重复导入");
    // 没启用过的本地配置，原文件改动后跟着更新
    let more = needs_overlay.replace(']', &format!(", {}]", node("新加的", "socks5", socks)));
    write("profiles/l.yaml", &more);
    assert_eq!(names(&proxy(&core, &ids[1])), ["自建", "新加的"]);

    // 地址：名称取自响应头，撞名加序号。内容不对时什么都不留下
    let body = proxies(&[node("甲", "socks5", socks)]);
    world.airport(&body);
    let url = core.import_proxies(&[], &world.airport_url()).unwrap();
    let url = proxy(&core, &url[0]);
    assert_eq!(url.name, "机场 2");
    assert_eq!(url.usage.unwrap().expire, Some(1824287356));
    assert_eq!(world.control("")["airport"][0], "clash.meta");
    let folders = || fs::read_dir(world.dir.join("proxies")).unwrap().count();
    let count = folders();
    for (body, reason) in [
        ("dHJvamFuOi8vc2VjcmV0QGEudGVzdDo0NDM=", "不是 Clash 配置"),
        ("<html>login</html>", "不是 Clash 配置"),
        ("proxies: []", "没有可用节点"),
        ("down", "订阅网站故障"),
    ] {
        world.airport(body);
        let error = core.import_proxies(&[], &world.airport_url()).unwrap_err();
        assert!(error.contains(reason), "{error}");
        assert!(!error.contains("airport-secret"));
    }
    assert_eq!((folders(), core.snapshot().proxies.len()), (count, 4));

    // 文件：带引号的路径也认
    let file = world.dir.join("ISP1.yaml");
    fs::write(&file, &body).unwrap();
    let quoted = format!("\"{}\"", file.display());
    let own = core.import_proxies(&[], &quoted).unwrap().remove(0);
    assert_eq!(proxy(&core, &own).name, "ISP1 2", "不分大小写重名");
    fs::write(&file, "just text").unwrap();
    assert!(core.import_proxies(&[], &quoted).is_err());
    assert!(core.import_proxies(&[], "example.com").is_err());
    assert!(core.import_proxies(&[], "").is_err());

    // 改名和间隔
    assert!(core.save_proxy(&own, "机场", true, 1440).is_err());
    assert!(core.save_proxy(&own, "ISP1", true, 1440).is_err());
    assert!(core.save_proxy(&own, " ", true, 1440).is_err());
    assert!(core.save_proxy(&own, &"长".repeat(31), true, 1440).is_err());
    for minutes in [0, 1_000_000] {
        assert!(core.save_proxy(&url.id, "x", true, minutes).is_err());
    }
    core.save_proxy(&url.id, " 备用 ", false, 999_999).unwrap();
    let saved = proxy(&core, &url.id);
    assert_eq!(
        (
            saved.name.as_str(),
            saved.auto_update,
            saved.interval_minutes
        ),
        ("备用", false, 999_999)
    );

    // 有档案引用时后端拒绝删除
    let work = core.create_profile("工作", &url.id, "甲").unwrap();
    assert!(core.delete_proxy(&url.id).unwrap_err().contains("1 个档案"));
    core.set_line(&work, &own, "甲").unwrap();
    core.delete_proxy(&url.id).unwrap();
    assert!(!world.dir.join("proxies").join(&url.id).exists());

    let other = core.create_profile("依赖覆写", &ids[1], "自建").unwrap();
    let error = core.activate(&other).unwrap_err();
    assert!(error.contains("请先在 Clash Verge 中启用"), "{error}");

    let text = serde_json::to_string(&core.snapshot()).unwrap();
    assert!(!text.contains("airport-secret"), "快照带出了订阅地址");
    world.assert_logs_clean();
}

/// 一个代理给两个档案用不同的节点；两个代理里的同名节点各记各的出口
#[test]
fn proxies_are_shared_but_exits_are_not_mixed() {
    let world = World::new();
    let core = world.open();
    let write = |file: &str, body: String| {
        let path = world.dir.join(file);
        fs::write(&path, body).unwrap();
        import_file(&core, &path)
    };
    let (socks, http) = (world.port("socks"), world.port("http"));
    let a = write(
        "a.yaml",
        proxies(&[node("甲", "socks5", socks), node("乙", "http", http)]),
    );
    let b = write("b.yaml", proxies(&[node("甲", "http", http)]));
    let first = core.create_profile("一", &a, "甲").unwrap();
    let second = core.create_profile("二", &a, "乙").unwrap();
    let third = core.create_profile("三", &b, "甲").unwrap();

    core.activate(&first).unwrap();
    assert!(world.saw("socks", "exit.test") && !world.saw("http", "exit.test"));
    let old = core.snapshot().manager.endpoint.unwrap();
    core.activate(&second).unwrap();
    assert!(world.saw("http", "exit.test"));

    // 另一个代理的同名节点有自己的出口
    world.control("exit=198.51.100.7");
    core.activate(&third).unwrap();
    let error = core.activate(&first).unwrap_err();
    assert!(error.contains("198.51.100.7"), "{error}");
    world.control(&format!("exit={EXIT}"));
    core.activate(&first).unwrap();
    let exits = world.saved()["exits"].clone();
    assert_eq!(exits[format!("{a}/甲")]["ip"], EXIT);
    assert_eq!(exits[format!("{b}/甲")]["ip"], "198.51.100.7");

    // 换代理但节点同名，也是换线路：端口和密钥都换新
    world.control("exit=198.51.100.7");
    let previous = core.snapshot().manager.endpoint.unwrap();
    core.set_line(&first, &b, "甲").unwrap();
    let next = core.snapshot();
    assert_ne!(next.manager.endpoint.unwrap().proxy_port, old.proxy_port);
    let profile = next.profiles.iter().find(|it| it.id == first).unwrap();
    assert_eq!((&profile.proxy, profile.node.as_str()), (&b, "甲"));
    assert!(!alive(previous.core_pid));
    core.stop().unwrap();
    assert_eq!(cores(), NONE);
}

/// 下载不走代理环境变量；失败、超时都保留旧节点，报错和日志不含地址
#[test]
fn proxies_download_directly_and_keep_old_nodes_on_failure() {
    // SAFETY: 每个用例独占一个进程，此时还没有其他线程
    unsafe {
        for key in ["http_proxy", "https_proxy", "all_proxy"] {
            std::env::set_var(key, "http://127.0.0.1:1");
        }
        std::env::remove_var("no_proxy");
    }
    let mut world = World::new();
    world.settings.download_timeout = Duration::from_secs(1);
    let core = world.open();
    world.airport(&proxies(&[node("甲", "socks5", world.port("socks"))]));
    let id = core
        .import_proxies(&[], &world.airport_url())
        .unwrap()
        .remove(0);

    let first = proxy(&core, &id);
    for (body, reason) in [
        ("hang", "下载超时"),
        ("down", "订阅网站故障"),
        ("not yaml: [", "不是 Clash 配置"),
        ("proxies: []", "没有可用节点"),
    ] {
        world.airport(body);
        let error = core.update_proxy(&id).unwrap_err();
        assert!(error.contains(reason), "{error}");
        assert!(!error.contains("airport-secret"));
        let now = proxy(&core, &id);
        assert_eq!(now.failure.unwrap().reason, reason);
        assert_eq!((now.nodes.len(), now.updated), (1, first.updated));
        assert!(!now.updating);
    }
    world.airport(&proxies(&[node("乙", "socks5", world.port("socks"))]));
    core.update_proxy(&id).unwrap();
    let now = proxy(&core, &id);
    assert!(now.failure.is_none() && now.updated > first.updated);
    assert_eq!(now.nodes[0].name, "乙");

    let log = fs::read_to_string(world.dir.join("subscription.log")).unwrap();
    assert!(log.contains("class=timeout") && log.contains("更新成功"));
    world.assert_logs_clean();
}

/// 参数原样送到机场，直接写的中文编码后再发。导入和更新都一样
#[test]
fn proxies_address_keeps_parameters_and_chinese() {
    let world = World::new();
    let core = world.open();
    let socks = world.port("socks");
    let params = serde_json::json!({"token": "abc+1", "flag": "clash", "x": "a b"});
    let chinese = serde_json::json!({"token": "令牌", "名称": "香港"});
    let encoded =
        "/%E6%9C%BA%E5%9C%BA?token=%E4%BB%A4%E7%89%8C&%E5%90%8D%E7%A7%B0=%E9%A6%99%E6%B8%AF";
    let plain = "?token=abc%2B1&flag=clash&x=a+b";
    for (suffix, sent, path, params) in [
        (plain, plain, "", &params),
        ("/机场?token=令牌&名称=香港", encoded, "/机场", &chinese),
        // 从浏览器复制出来的是编码后的，不能再编码一遍
        (encoded, encoded, "/机场", &chinese),
    ] {
        let before = world.airport_requests().len();
        world.airport(&proxies(&[node("甲", "socks5", socks)]));
        let url = world.airport_url() + suffix;
        let id = core.import_proxies(&[], &url).unwrap().remove(0);
        assert_eq!(proxy(&core, &id).nodes[0].name, "甲");
        world.airport(&proxies(&[node("乙", "socks5", socks)]));
        core.update_proxy(&id).unwrap();
        assert_eq!(proxy(&core, &id).nodes[0].name, "乙");

        let requests = world.airport_requests();
        assert_eq!(requests.len(), before + 2);
        for request in &requests[before..] {
            assert_eq!(request["raw"], format!("/airport-secret{sent}"));
            assert_eq!(request["path"], format!("/airport-secret{path}"));
            assert_eq!(&request["params"], params);
        }
        assert_snapshot_clean(&core);
    }
    world.assert_logs_clean();
}

/// 跳转后的订阅能导入和更新，下次仍从填写的地址开始
#[test]
fn proxies_address_follows_redirects() {
    let world = World::new();
    let core = world.open();
    let socks = world.port("socks");
    for code in [301, 302] {
        let before = world.airport_requests().len();
        world.airport(&proxies(&[node("甲", "socks5", socks)]));
        let url = format!("{}/{code}?token=abc%2B1", world.airport_url());
        let id = core.import_proxies(&[], &url).unwrap().remove(0);
        assert_eq!(proxy(&core, &id).nodes[0].name, "甲");
        world.airport(&proxies(&[node("乙", "socks5", socks)]));
        core.update_proxy(&id).unwrap();
        assert_eq!(proxy(&core, &id).nodes[0].name, "乙");

        let requests = world.airport_requests();
        let seen: Vec<&str> = requests[before..]
            .iter()
            .map(|request| request["raw"].as_str().unwrap())
            .collect();
        let first = format!("/airport-secret/{code}?token=abc%2B1");
        let moved = "/airport-secret/moved?token=moved%2B1";
        assert_eq!(seen, [first.as_str(), moved, first.as_str(), moved]);
        assert_snapshot_clean(&core);
    }
    world.assert_logs_clean();
}

/// 首次导入失败什么都不留下，更新失败保留旧节点和更新时间。
/// 失败的响应里也带着可用的新节点，误用就会被发现
#[test]
fn proxies_address_failures_leave_nothing_and_keep_old_nodes() {
    let world = World::new();
    let socks = world.port("socks");
    let plain = world.airport_url() + "?token=abc%2B1";
    let moved = world.airport_url() + "/302?token=abc%2B1";
    let secure = format!(
        "https://127.0.0.1:{}/airport-secret?token=abc%2B1",
        world.port("tls")
    );
    let cases = [
        ("401", &plain, "订阅网站拒绝访问"),
        ("403", &plain, "订阅网站拒绝访问"),
        ("404", &plain, "订阅地址不存在"),
        ("429", &plain, "请求过于频繁"),
        ("cut", &plain, "连接中断"),
        ("403", &moved, "订阅网站拒绝访问"),
        ("cut", &moved, "连接中断"),
        ("", &secure, "证书无效"),
    ];
    let mut core = world.open();
    for (index, (fail, url, reason)) in cases.into_iter().enumerate() {
        let case = format!("第 {} 种：{fail} {reason}", index + 1);

        // 首次导入
        world.airport(&proxies(&[node("乙", "socks5", socks)]));
        world.control(&format!("airport_fail={fail}"));
        let count = (world.proxy_folders(), core.snapshot().proxies.len());
        let error = core.import_proxies(&[], url).expect_err(&case);
        assert!(error.contains(reason), "{case}：{error}");
        assert_no_address(&error);
        assert_eq!(
            (world.proxy_folders(), core.snapshot().proxies.len()),
            count,
            "{case}：留下了代理或目录"
        );
        assert_snapshot_clean(&core);

        // 先正常导入，再更新失败。证书无效的地址导入不了，所以导入后改成它
        world.airport(&proxies(&[node("甲", "socks5", socks)]));
        world.control("airport_fail=");
        let good = if *url == secure { &plain } else { url };
        let id = core.import_proxies(&[], good).unwrap().remove(0);
        if good != url {
            drop(core);
            let mut saved = world.saved();
            let all = saved["proxies"].as_array_mut().unwrap();
            let own = all.iter_mut().find(|it| it["id"] == id.as_str()).unwrap();
            assert_eq!(own["source"]["url"], good.as_str());
            own["source"]["url"] = url.as_str().into();
            fs::write(world.dir.join("profiles.json"), saved.to_string()).unwrap();
            core = world.open();
        }
        let before = proxy(&core, &id);
        assert!(before.updated.is_some() && before.failure.is_none());
        let file = world.dir.join("proxies").join(&id).join("source.yaml");
        let source = fs::read_to_string(&file).unwrap();

        world.airport(&proxies(&[node("乙", "socks5", socks)]));
        world.control(&format!("airport_fail={fail}"));
        let error = core.update_proxy(&id).expect_err(&case);
        assert!(error.contains(reason), "{case}：{error}");
        assert_no_address(&error);
        let now = proxy(&core, &id);
        assert_eq!(now.failure.unwrap().reason, reason, "{case}");
        assert_eq!((now.nodes.len(), now.nodes[0].name.as_str()), (1, "甲"));
        assert_eq!(now.updated, before.updated, "{case}：改了更新时间");
        assert!(!now.updating);
        assert_eq!(fs::read_to_string(&file).unwrap(), source, "{case}");
        let saved = world.saved();
        let all = saved["proxies"].as_array().unwrap();
        let own = all.iter().find(|it| it["id"] == id.as_str()).unwrap();
        assert_eq!(own["updated"].as_u64(), before.updated, "{case}");
        assert_snapshot_clean(&core);
    }
    let log = fs::read_to_string(world.dir.join("subscription.log")).unwrap();
    assert_eq!(log.matches("更新失败").count(), cases.len(), "{log}");
    world.assert_logs_clean();
}

#[test]
fn proxies_update_only_when_due() {
    let world = World::new();
    world.airport(&proxies(&[node("甲", "socks5", world.port("socks"))]));
    let core = world.open();
    let id = core
        .import_proxies(&[], &world.airport_url())
        .unwrap()
        .remove(0);
    core.update_due(true);
    assert_eq!(world.downloads(), 1, "没到期不更新");
    drop(core);

    world.age(1441);
    let core = world.open();
    core.save_proxy(&id, "机场", false, 1440).unwrap();
    core.update_due(true);
    assert_eq!(world.downloads(), 1, "关闭后不更新");
    core.save_proxy(&id, "机场", true, 1440).unwrap();

    // 失败后不立即重试，重新打开时才立即更新
    world.airport("down");
    core.update_due(false);
    assert_eq!(world.downloads(), 2);
    core.update_due(false);
    assert_eq!(world.downloads(), 2, "失败后没有等待就重试");
    drop(core);
    world.airport(&proxies(&[node("乙", "socks5", world.port("socks"))]));
    let core = world.open();
    core.update_due(true);
    assert_eq!(world.downloads(), 3);
    let now = proxy(&core, &id);
    assert!(now.failure.is_none() && now.nodes[0].name == "乙");
    core.update_due(false);
    assert_eq!(world.downloads(), 3);
}

/// 更新后正在运行的档案原地用上新节点：不重启内核，不停应用，中转和自己加的节点都在
#[test]
fn proxies_update_running_line_in_place() {
    let world = World::new();
    let clash = world.dir.join("clash");
    fs::create_dir_all(clash.join("profiles")).unwrap();
    let write = |file: &str, text: &str| fs::write(clash.join(file), text).unwrap();
    write(
        "profiles.yaml",
        &format!(
            "current: r\nitems:\n  - {{uid: r, type: remote, name: 机场, file: r.yaml, url: '{}'}}\n",
            world.airport_url()
        ),
    );
    let relay = |port: &str| node("中转", "http", world.port(port));
    write("profiles/r.yaml", &proxies(&[relay("relay_a")]));
    let own = node("自建", "socks5", world.port("socks")).replace('}', ", dialer-proxy: 组}");
    write(
        "clash-verge.yaml",
        &format!(
            "{}\nproxy-groups: [{{name: 组, type: select, proxies: [中转]}}]\n",
            proxies(&[relay("relay_a"), own])
        ),
    );
    let core = Core::open(
        world.dir.clone(),
        None,
        Some(clash.clone()),
        world.settings.clone(),
    )
    .unwrap();
    let id = core.snapshot().proxies[0].id.clone();
    let work = core.create_profile("工作", &id, "自建").unwrap();
    core.activate(&work).unwrap();
    let at = core.snapshot().manager.endpoint.unwrap();
    let shell = core.launch("powershell").unwrap();
    assert_subscription_route(&world, at, "socks", "a", "before.biz.test");
    let config = world.running_config();
    let provider = &config["proxy-providers"]["profile-provider-1"];
    assert_eq!(provider["type"], "file");
    assert!(
        !fs::read_to_string(world.run_dir().join("active.yaml"))
            .unwrap()
            .contains("airport-secret")
    );

    // 更新时正在传输的长连接，例如 AI 正在流式回答
    let open_stream = || {
        let mut stream = Command::new("curl.exe")
            .args(["-s", "-N", "--noproxy", "", "-x"])
            .arg(format!("http://127.0.0.1:{}", at.proxy_port))
            .arg("http://long.test/slow")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut body = stream.stdout.take().unwrap();
        body.read_exact(&mut [0; 1]).unwrap();
        (stream, body)
    };
    let (mut stream, mut body) = open_stream();

    world.airport(&proxies(&[relay("relay_b")]));
    core.update_proxy(&id).unwrap();
    assert_subscription_route(&world, at, "socks", "b", "after.biz.test");
    body.read_exact(&mut [0; 30]).unwrap();
    assert!(stream.try_wait().unwrap().is_none(), "更新断开了长连接");
    stream.kill().unwrap();
    stream.wait().unwrap();
    let same = |core: &Core| {
        let state = core.snapshot().manager;
        assert_eq!(state.endpoint, Some(at), "内核重启了");
        assert!(alive(shell), "更新停掉了应用");
        state
    };
    let sub = same(&core).subscriptions.remove(0);
    assert!(sub.updated.is_some() && sub.failure.is_none() && !sub.missing);

    // 下载失败继续用旧节点，档案页能看到原因
    world.airport("down");
    assert!(core.refresh_subscription().is_err());
    assert!(same(&core).subscriptions[0].failure.is_some());
    assert_subscription_route(&world, at, "socks", "b", "kept.biz.test");

    // 节点没有了：请求被拒绝，不直连，也不换成别的节点。恢复后自动可用
    for body in [
        proxies(&[node("中转 2", "http", world.port("relay_a"))]),
        proxies(&[
            relay("relay_a").replace("http", "direct"),
            node("别的", "http", 1),
        ]),
    ] {
        let (mut stream, mut rest) = open_stream();
        world.airport(&body);
        core.refresh_subscription().unwrap();
        assert!(same(&core).subscriptions[0].missing);
        assert_chain_blocked(&world, at, "missing.biz.test");
        // 只拦新连接，已经建立的继续走原来的节点
        rest.read_exact(&mut [0; 30]).unwrap();
        assert!(stream.try_wait().unwrap().is_none(), "节点消失断开了旧连接");
        stream.kill().unwrap();
        stream.wait().unwrap();
        world.airport(&proxies(&[relay("relay_a")]));
        core.update_proxy(&id).unwrap();
        assert!(!same(&core).subscriptions[0].missing);
        assert_subscription_route(&world, at, "socks", "a", "recovered.biz.test");
    }

    // 中转关系变了不能原地替换，保持原线路
    write(
        "clash-verge.yaml",
        &proxies(&[
            relay("relay_a"),
            node("自建", "socks5", world.port("socks")),
        ]),
    );
    assert_eq!(proxy(&core, &id).nodes.len(), 2);
    world.airport(&proxies(&[relay("relay_b")]));
    core.update_proxy(&id).unwrap();
    assert_subscription_route(&world, at, "socks", "a", "deferred.biz.test");
    core.activate(&work).unwrap();
    let next = core.snapshot().manager.endpoint.unwrap();
    let before = world.control("")["relay"].as_array().unwrap().len();
    assert_eq!(via(next, "http://flat.biz.test/").0, "200");
    let relays = world.control("")["relay"].as_array().unwrap().len();
    assert_eq!(relays, before, "下次激活应该用新的线路");
    core.stop().unwrap();
    assert!(!alive(shell));
    assert_eq!(cores(), NONE);
    world.assert_logs_clean();
}

/// 先写临时文件再替换时，内核的文件监视照常生效，不依赖管理接口
#[test]
fn proxies_file_replacement_is_noticed_by_core() {
    let world = World::new();
    world.airport(&proxies(&[node("甲", "socks5", world.port("socks"))]));
    let core = world.open();
    let id = core
        .import_proxies(&[], &world.airport_url())
        .unwrap()
        .remove(0);
    let work = core.create_profile("工作", &id, "甲").unwrap();
    core.activate(&work).unwrap();
    let at = core.snapshot().manager.endpoint.unwrap();
    let file = world.run_dir().join("providers/profile-provider-0.yaml");
    for round in 0..2 {
        let (kind, port) = [("http", "http"), ("socks5", "socks")][round];
        let temp = file.with_extension("tmp");
        fs::write(&temp, proxies(&[node("甲", kind, world.port(port))])).unwrap();
        fs::rename(&temp, &file).unwrap();
        let mut count = 0;
        assert!(
            wait(|| {
                count += 1;
                let host = format!("watch-{round}-{count}.test");
                via(at, &format!("http://{host}/"));
                world.saw(port, &host)
            }),
            "第 {round} 次替换后内核没有加载"
        );
    }
    core.stop().unwrap();
}

/// 出口节点的参数被订阅更新改变时接受新 IP，没变而 IP 变了照旧停应用
#[test]
fn proxies_exit_may_change_only_with_its_parameters() {
    let mut world = World::new();
    world.settings.exit_interval = Duration::from_secs(1);
    let exit = |kind: &str, port: &str| proxies(&[node("出口", kind, world.port(port))]);
    world.airport(&exit("socks5", "socks"));
    let core = world.open();
    let id = core
        .import_proxies(&[], &world.airport_url())
        .unwrap()
        .remove(0);
    let work = core.create_profile("工作", &id, "出口").unwrap();
    core.activate(&work).unwrap();
    let at = core.snapshot().manager.endpoint;
    let shell = core.launch("powershell").unwrap();
    let saved = || world.saved()["exits"][format!("{id}/出口")].clone();
    let old = saved();
    assert_eq!(old["ip"], EXIT);

    world.airport(&exit("http", "http"));
    core.update_proxy(&id).unwrap();
    world.control("exit=198.51.100.7");
    let next = Some("198.51.100.7".parse().unwrap());
    assert!(
        wait(|| core.snapshot().manager.exit_ip == next),
        "没有接受新的出口：{:?}",
        core.snapshot().manager.error
    );
    assert_eq!(core.snapshot().manager.endpoint, at);
    assert!(alive(shell));
    core.snapshot();
    assert_eq!(saved()["ip"], "198.51.100.7");
    assert_ne!(saved()["print"], old["print"]);

    // 参数不变，出口又变了
    world.control("exit=198.51.100.8");
    assert!(
        wait(|| core.snapshot().manager.status == Status::Failed),
        "没有发现出口变化"
    );
    assert!(wait(|| !alive(shell)));
    assert!(core.activate(&work).is_err(), "重试也要求与记录一致");

    // 没有运行时更新过参数，下次启动接受新 IP
    world.airport(&exit("socks5", "socks"));
    core.update_proxy(&id).unwrap();
    core.activate(&work).unwrap();
    assert_eq!(saved()["ip"], "198.51.100.8");
    core.stop().unwrap();
    assert_eq!(cores(), NONE);
}

/// 内核自己更新的订阅当出口时，规则相同
#[test]
fn subscription_exit_may_change_with_its_parameters() {
    let mut world = World::new();
    world.settings.exit_interval = Duration::from_secs(1);
    world.control("subscription=edge");
    let mut profile = subscription_profile(&world, "SOCKS", 86400, true);
    let cache = proxies(&[node("中转 04", "socks5", world.port("socks"))]);
    fs::write(world.dir.join("original.yaml"), cache).unwrap();
    let config = ClashConfig::load(&world.dir.join("source.yaml"), world.dir.clone()).unwrap();
    profile.chain = config.chain("中转 04").unwrap();
    world.settings.ip_check = Some(check_plan());
    let manager = Manager::new(world.settings.clone());
    let at = activate(&manager, &profile, &[]);
    let old = manager.exit().unwrap();
    assert_eq!(settled(&manager).exit, old.ip);
    manager.refresh_subscriptions().unwrap();
    world.control("exit=198.51.100.7");
    let next = Some("198.51.100.7".parse().unwrap());
    assert!(wait(|| manager.state().exit_ip == next), "没有接受新出口");
    assert_eq!(manager.state().endpoint, Some(at));
    assert_ne!(manager.exit().unwrap().print, old.print);
    assert!(
        wait(|| manager.state().ip_check.is_some_and(|check| {
            Some(check.exit) == next && check.status == ipcheck::Status::Passed
        })),
        "出口换了要重新检查"
    );
    world.control("exit=198.51.100.8");
    assert!(wait(|| manager.state().status == Status::Failed));
}

/// 激活后在后台检查出口和 DNS 地区，不挡激活和应用，请求都经档案线路
#[test]
fn ip_check_runs_after_activation_without_blocking_it() {
    let mut world = World::new();
    world.settings.ip_check = Some(check_plan());
    world.control("check_delay=1500");
    let manager = Manager::new(world.settings.clone());
    activate(&manager, &world.profile("A"), &[world.app("app")]);
    let state = manager.state();
    assert_eq!(state.status, Status::Running);
    assert_eq!(
        state.ip_check.as_ref().map(|check| check.status),
        Some(ipcheck::Status::Checking),
        "激活不等检查"
    );
    world.app_dumps("app");

    let check = settled(&manager);
    assert_eq!(check.status, ipcheck::Status::Passed, "{check:?}");
    assert_eq!(check.exit, EXIT.parse::<Ipv4Addr>().unwrap());
    let names: Vec<_> = check.items.iter().map(|item| item.name).collect();
    assert_eq!(names, ["出口", "Claude", "ChatGPT", "DNS"]);
    assert!(check.items.iter().all(|item| item.regions == ["JP"]));
    assert_eq!(
        check_item(&check, "出口").ips,
        [EXIT.parse::<std::net::IpAddr>().unwrap()]
    );
    assert_eq!(
        check_item(&check, "DNS").ips,
        ["198.51.100.53".parse::<std::net::IpAddr>().unwrap()]
    );
    let events = world.control("");
    let paths: Vec<_> = events["check"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    assert_eq!(paths.iter().filter(|p| p.starts_with("/trace/")).count(), 4);
    assert_eq!(paths.iter().filter(|p| **p == "/dnsdetection/").count(), 2);
    assert_eq!(
        paths.iter().filter(|p| p.starts_with("/json/")).count(),
        1,
        "网站看到的出口地区一致时不再查出口"
    );
    assert!(world.saw("socks", "exit.test:443"), "检查请求要经档案线路");

    // 界面拿到的快照里只有检查结果，没有原来的核对项
    let json = serde_json::to_value(manager.state()).unwrap();
    assert_eq!(json["ip_check"]["status"], "passed");
    assert!(json.get("checks").is_none());
    manager.stop().unwrap();
}

/// 不在支持地区的判失败；限流不重试，算没查完；重新检查不影响运行
#[test]
fn ip_check_reports_unsupported_dns_and_rate_limits() {
    let mut world = World::new();
    world.settings.ip_check = Some(check_plan());
    world.control("check_geo=198.51.100.53=HK");
    let manager = Manager::new(world.settings.clone());
    let at = activate(&manager, &world.profile("A"), &[]);
    let check = settled(&manager);
    assert_eq!(check.status, ipcheck::Status::Failed, "{check:?}");
    let dns = check_item(&check, "DNS");
    assert_eq!(dns.status, ipcheck::Status::Failed);
    assert_eq!(dns.regions, ["HK"]);
    assert_eq!(check_item(&check, "出口").status, ipcheck::Status::Passed);
    assert_eq!(manager.state().status, Status::Running, "没通过也不停档案");

    world.control("check_geo=&check_trace=limit");
    let before = world.control("")["check"].as_array().unwrap().len();
    manager.recheck().unwrap();
    let check = settled(&manager);
    assert_eq!(check.status, ipcheck::Status::Unexecuted, "{check:?}");
    assert_eq!(
        check_item(&check, "Claude").problem.as_deref(),
        Some("检测网站限流了")
    );
    assert_eq!(check_item(&check, "DNS").status, ipcheck::Status::Passed);
    let events = world.control("");
    let traces = events["check"].as_array().unwrap()[before..]
        .iter()
        .filter(|x| x.as_str().unwrap().starts_with("/trace/"))
        .count();
    assert_eq!(traces, 4, "限流不重试");
    assert_eq!(manager.state().endpoint, Some(at), "重新检查不重启内核");
    manager.stop().unwrap();
    assert!(manager.recheck().is_err(), "没有运行时不能检查");
}

/// 换了会话，旧检查的结果不写回
#[test]
fn ip_check_result_is_dropped_when_the_line_changes() {
    let mut world = World::new();
    world.settings.ip_check = Some(check_plan());
    world.control("check_delay=1500");
    let manager = Manager::new(world.settings.clone());
    activate(&manager, &world.profile("A"), &[]);
    assert_eq!(
        manager.state().ip_check.map(|check| check.status),
        Some(ipcheck::Status::Checking)
    );
    manager.stop().unwrap();
    assert!(manager.state().ip_check.is_none());
    thread::sleep(Duration::from_secs(3));
    assert!(manager.state().ip_check.is_none(), "旧检查的结果不能写回");

    world.control("check_delay=0");
    activate(&manager, &world.profile("A"), &[]);
    assert_eq!(settled(&manager).status, ipcheck::Status::Passed);
    manager.stop().unwrap();
}

/// 转发到 `target` 的节点。每个连接先交给 `accept`，返回 false 就断开
fn gate(target: u16, accept: impl Fn(usize) -> bool + Send + Sync + 'static) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accept = Arc::new(accept);
    thread::spawn(move || {
        for (count, client) in listener.incoming().map_while(Result::ok).enumerate() {
            let accept = accept.clone();
            thread::spawn(move || {
                if !accept(count) {
                    return;
                }
                let server = TcpStream::connect(("127.0.0.1", target)).unwrap();
                let (mut from, mut to) = (client.try_clone().unwrap(), server.try_clone().unwrap());
                thread::spawn(move || {
                    let _ = std::io::copy(&mut from, &mut to);
                    let _ = to.shutdown(std::net::Shutdown::Both);
                });
                let (mut from, mut to) = (server, client);
                let _ = std::io::copy(&mut from, &mut to);
                let _ = to.shutdown(std::net::Shutdown::Both);
            });
        }
    });
    port
}

/// 延迟不含建立连接的时间，偶尔失败一次的节点会再测一次
#[test]
fn proxies_latency_skips_setup_time_and_retries() {
    const SETUP: Duration = Duration::from_millis(1500);
    let mut world = World::new();
    world.settings.latency_url = "http://delay.test/".into();
    let socks = world.port("socks");
    let slow = gate(socks, |_| {
        thread::sleep(SETUP);
        true
    });
    let flaky = gate(socks, |count| count > 0);
    let file = world.dir.join("nodes.yaml");
    let body = proxies(&[
        node("连接慢", "socks5", slow),
        node("偶尔失败", "socks5", flaky),
    ]);
    fs::write(&file, body).unwrap();
    let core = world.open();
    let id = import_file(&core, &file);
    core.test_proxy(&id).unwrap();
    assert!(wait(|| !proxy(&core, &id).testing), "测试没有结束");
    let delays = proxy(&core, &id).delays;
    let slow = delays["连接慢"].unwrap();
    assert!(
        slow > 0 && u128::from(slow) < SETUP.as_millis(),
        "延迟含有建立连接的时间：{delays:?}"
    );
    assert!(delays["偶尔失败"].unwrap() > 0, "没有再测一次：{delays:?}");
}

/// 测延迟用独立的临时内核，逐个给出结果，结束后不留进程和目录
#[test]
fn proxies_latency_uses_a_separate_core() {
    let mut world = World::new();
    world.settings.latency_url = "http://delay.test/".into();
    world.settings.latency_timeout = Duration::from_secs(2);
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let silent = silent.local_addr().unwrap().port();
    let socks = world.port("socks");
    let file = world.dir.join("nodes.yaml");
    let body = proxies(&[
        node("正常", "socks5", socks),
        node("坏", "ss", 1).replace('}', ", cipher: nope, password: x}"),
        node("带中转", "socks5", socks).replace('}', ", dialer-proxy: 中转}"),
        node("中转", "http", world.port("relay_a")),
        node("不通", "socks5", 1),
        node("没反应", "socks5", silent),
        node("解析不了", "socks5", socks).replace('}', ", dialer-proxy: 没有}"),
    ]);
    fs::write(&file, body).unwrap();
    let left = world.dir.join("latency/left");
    fs::create_dir_all(&left).unwrap();
    let core = world.open();
    assert!(!left.exists(), "没有清理上次残留的目录");
    let id = import_file(&core, &file);
    let work = core.create_profile("工作", &id, "正常").unwrap();
    core.activate(&work).unwrap();
    let at = core.snapshot().manager.endpoint.unwrap();
    let mine = cores();

    // 档案运行后只测正在用的节点
    core.test_node(&id, "正常").unwrap();
    assert!(wait(|| !proxy(&core, &id).testing), "测试没有结束");
    let delays = proxy(&core, &id).delays;
    assert!(
        delays.len() == 1 && delays["正常"].unwrap() > 0,
        "应该只测当前节点：{delays:?}"
    );
    // 只测一个的还没完又要测全部，改测全部
    core.test_node(&id, "不通").unwrap();
    core.test_proxy(&id).unwrap();
    let first = proxy(&core, &id);
    assert!(first.testing && first.delays.len() == 7);
    core.test_proxy(&id).unwrap();
    assert!(wait(|| !proxy(&core, &id).testing), "测试没有结束");
    let delays = proxy(&core, &id).delays;
    for name in ["正常", "带中转"] {
        assert!(delays[name].unwrap() > 0, "{name} 应该能通：{delays:?}");
    }
    // 中转只放行模拟的 ISP 端口，直接当出口时不通
    for name in ["坏", "不通", "没反应", "解析不了", "中转"] {
        assert_eq!(delays[name], Some(0), "{name}：{delays:?}");
    }
    assert!(world.saw("relay", &format!("a 127.0.0.1:{socks}")));
    let clean = || fs::read_dir(world.dir.join("latency")).map_or(0, Iterator::count) == 0;
    assert!(clean(), "留下了目录");
    assert_eq!(cores(), mine, "留下了进程或影响了运行中的档案");
    assert_eq!(via(at, "http://still.biz.test/").0, "200");

    // 删除代理或退出软件时停掉测试
    let spare = import_file(&core, &file);
    core.test_proxy(&spare).unwrap();
    assert!(wait(|| cores().len() > mine.len()));
    core.delete_proxy(&spare).unwrap();
    assert!(wait(|| clean() && cores() == mine));
    core.test_proxy(&id).unwrap();
    assert!(wait(|| cores().len() > mine.len()));
    core.shutdown();
    assert!(clean());
    assert!(wait(|| cores().is_empty()));
}

/// 机场节点经中转到出口。只换中转的端口，出口节点不变
fn relayed(world: &World, relay: &str) -> String {
    proxies(&[
        node("中转", "http", world.port(relay)),
        node("出口", "socks5", world.port("socks")).replace('}', ", dialer-proxy: 中转}"),
    ])
}

/// 打开软件、导入每分钟更新的订阅、激活并打开终端，定时更新由软件自己触发
fn open_scheduled(world: &World) -> (Arc<Core>, Endpoint, u32) {
    world.airport(&relayed(world, "relay_a"));
    let core = world.open();
    let id = core
        .import_proxies(&[], &world.airport_url())
        .unwrap()
        .remove(0);
    core.save_proxy(&id, "机场", true, 1).unwrap();
    let work = core.create_profile("工作", &id, "出口").unwrap();
    core.activate(&work).unwrap();
    let shell = core.launch("powershell").unwrap();
    core.schedule();
    let at = core.snapshot().manager.endpoint.unwrap();
    (core, at, shell)
}

/// 连续使用两分钟，期间订阅到期更新两次、出口反复核对。每个请求都要成功，
/// 内核、终端和一直开着的长连接都不能断
#[test]
fn line_stays_up_for_two_minutes() {
    let mut world = World::new();
    world.settings.exit_interval = Duration::from_secs(5);
    let (core, at, shell) = open_scheduled(&world);
    let mut stream = Command::new("curl.exe")
        .args(["-s", "-N", "--noproxy", "", "-x"])
        .arg(format!("http://127.0.0.1:{}", at.proxy_port))
        .arg("http://long.test/slow")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut body = stream.stdout.take().unwrap();
    body.read_exact(&mut [0; 1]).unwrap();

    let exits = || {
        let seen = world.control("");
        let all = seen["socks"].as_array().unwrap().iter();
        all.filter(|x| *x == "exit.test:443").count()
    };
    let (checked, started) = (exits(), Instant::now());
    let (mut count, mut relay) = (0, "a");
    while started.elapsed() < Duration::from_secs(125) {
        // 每次更新前换掉订阅内容，更新后请求应改走新的中转
        let next = match world.downloads() {
            1 => "b",
            _ => "a",
        };
        if next != relay {
            world.airport(&relayed(&world, &format!("relay_{next}")));
            relay = next;
        }
        let (code, body) = via(at, &format!("http://n{count}.soak.test/"));
        assert_eq!(
            (code.as_str(), body.as_str()),
            ("200", "via-upstream"),
            "第 {count} 次请求失败，已运行 {:?}",
            started.elapsed()
        );
        let state = core.snapshot().manager;
        assert_eq!(state.status, Status::Running, "{:?}", state.error);
        assert_eq!(state.endpoint, Some(at), "内核重启了");
        assert!(state.subscriptions[0].failure.is_none());
        assert!(alive(shell), "终端意外关闭");
        count += 1;
        thread::sleep(Duration::from_secs(1));
    }
    assert!(count >= 60, "两分钟内只完成了 {count} 次请求");
    assert!(world.downloads() >= 3, "订阅没有按时更新两次");
    assert!(exits() - checked >= 15, "出口没有反复核对");
    let hops = world.control("");
    let hops = hops["relay"].as_array().unwrap();
    let last = |id: &str| {
        hops.iter()
            .rposition(|x| x.as_str().unwrap().starts_with(id))
    };
    assert!(last("b ").is_some(), "第一次更新没有生效");
    assert!(last("a ") > last("b "), "第二次更新没有生效");
    body.read_exact(&mut [0; 600]).unwrap();
    assert!(stream.try_wait().unwrap().is_none(), "长连接断了");
    stream.kill().unwrap();
    stream.wait().unwrap();
    assert!(!world.saw("direct", "") && !world.saw("dns", "soak.test"));
    core.shutdown();
    assert!(wait(|| !alive(shell) && cores().is_empty()), "退出后有残留");
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtSuspendProcess(process: windows_sys::Win32::Foundation::HANDLE) -> i32;
    fn NtResumeProcess(process: windows_sys::Win32::Foundation::HANDLE) -> i32;
}

fn freeze(pid: u32, frozen: bool) {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{OpenProcess, PROCESS_SUSPEND_RESUME},
    };
    // SAFETY: 只操作本测试启动的进程，句柄检查后使用并关闭
    let status = unsafe {
        let process = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
        assert!(!process.is_null(), "无法打开进程 {pid}");
        let status = if frozen {
            NtSuspendProcess(process)
        } else {
            NtResumeProcess(process)
        };
        CloseHandle(process);
        status
    };
    assert!(status >= 0, "无法冻结或恢复进程 {pid}：{status:#x}");
}

/// 模拟电脑睡眠：同时冻结 ioswitch、内核和终端 65 秒，期间断开全部旧连接，
/// 醒来后网络先不可用再恢复。没有让电脑真正睡眠
#[test]
fn line_recovers_after_simulated_sleep() {
    const CHILD: &str = "IOSWITCH_TEST_SLEEP";
    if std::env::var_os(CHILD).is_some() {
        // 由下面的父进程启动，扮演 ioswitch
        let mut world = World::new();
        world.settings.exit_interval = Duration::from_secs(2);
        let (_core, at, shell) = open_scheduled(&world);
        println!(
            "\nREADY {} {} {shell} {} {} {} {} {}",
            at.core_pid,
            world.mock.id(),
            at.proxy_port,
            at.controller_port,
            world.port("control"),
            world.port("relay_b"),
            world.dir.display()
        );
        thread::sleep(Duration::from_secs(180));
        return;
    }

    struct Host(Child, Option<(u32, PathBuf)>);
    impl Drop for Host {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
            // 模拟服务不归 ioswitch 管，由测试自己收尾
            if let Some((mock, dir)) = &self.1 {
                let _ = Command::new("taskkill")
                    .args(["/F", "/PID", &mock.to_string()])
                    .output();
                remove(dir);
            }
        }
    }
    let host = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "line_recovers_after_simulated_sleep",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut host = Host(host, None);
    let ready = BufReader::new(host.0.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .find_map(|line| line.strip_prefix("READY ").map(str::to_owned))
        .expect("子进程没有激活档案");
    let mut parts = ready.splitn(8, ' ');
    let mut next = || parts.next().unwrap().parse::<u32>().unwrap();
    let [core, mock, shell, proxy, controller_port, control, relay_b] =
        [next(), next(), next(), next(), next(), next(), next()];
    host.1 = Some((mock, parts.next().unwrap().into()));
    let at = Endpoint {
        core_pid: core,
        proxy_port: proxy as u16,
        controller_port: controller_port as u16,
    };
    let control = |query: &str| -> Json {
        let url = format!("http://127.0.0.1:{control}/?{query}");
        serde_json::from_str(&curl(&["--noproxy", "*", &url]).1).expect("模拟服务没有响应")
    };
    let last_relay = || {
        let events = control("");
        let last = events["relay"].as_array().unwrap().last().cloned();
        last.unwrap().as_str().unwrap()[..1].to_owned()
    };
    let request = |host: &str| via(at, &format!("http://{host}/"));
    assert_eq!(request("before.sleep.test").0, "200");
    assert_eq!(last_relay(), "a");

    let sleeping = [host.0.id(), core, shell];
    sleeping.iter().for_each(|pid| freeze(*pid, true));
    assert_eq!(request("asleep.test").0, "000", "进程没有真正冻结");
    // 睡眠期间旧连接失效，机场也换了中转
    control("socks=off");
    let body = control("");
    let socks = body["relay"].as_array().unwrap()[0].as_str().unwrap();
    let socks: u16 = socks.rsplit_once(':').unwrap().1.parse().unwrap();
    let updated = proxies(&[
        node("中转", "http", relay_b as u16),
        node("出口", "socks5", socks).replace('}', ", dialer-proxy: 中转}"),
    ]);
    let encoded: String = updated.bytes().map(|byte| format!("%{byte:02X}")).collect();
    control(&format!("airport={encoded}"));
    thread::sleep(Duration::from_secs(65));
    sleeping.iter().rev().for_each(|pid| freeze(*pid, false));

    // 刚醒来网络还没恢复：请求报错但不直连，应用不停
    for index in 0..5 {
        let (code, body) = request(&format!("offline{index}.sleep.test"));
        assert!(!code.starts_with('2') && body.is_empty(), "断网时仍有响应");
        thread::sleep(Duration::from_secs(1));
    }
    assert!(alive(core) && alive(shell), "醒来后停掉了内核或终端");

    control("socks=on");
    assert!(
        wait(|| request("after.sleep.test").0 == "200"),
        "网络恢复后没有恢复"
    );
    // 睡眠期间到期的订阅在醒来后补上更新
    assert!(
        wait(|| request("updated.sleep.test").0 == "200" && last_relay() == "b"),
        "醒来后没有更新到期的订阅"
    );
    // 再经过几轮出口和管理接口检查，确认不是刚好还没发现问题
    thread::sleep(Duration::from_secs(6));
    assert!(sleeping.iter().all(|pid| alive(*pid)));
    assert_eq!(request("stable.sleep.test").0, "200");
    let events = control("");
    for kind in ["direct", "dns"] {
        let list = events[kind].as_array().unwrap();
        let leaked = list
            .iter()
            .any(|x| x.as_str().unwrap().contains("sleep.test"));
        assert!(!leaked, "{kind} 收到了业务请求");
    }
}

/// 测延迟时 ioswitch 被强制结束，临时内核也不能留在后台
#[test]
fn proxies_latency_core_dies_with_ioswitch() {
    const CHILD: &str = "IOSWITCH_TEST_LATENCY";
    if std::env::var_os(CHILD).is_some() {
        // 由下面的父进程启动，扮演 ioswitch，测到一半等着被结束
        let mut world = World::new();
        // 内核接口的上限约 32 秒
        world.settings.latency_timeout = Duration::from_secs(30);
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        silent.set_nonblocking(true).unwrap();
        let port = silent.local_addr().unwrap().port();
        let file = world.dir.join("nodes.yaml");
        fs::write(&file, proxies(&[node("没反应", "socks5", port)])).unwrap();
        let core = world.open();
        let id = import_file(&core, &file);
        core.test_proxy(&id).unwrap();
        // 等到真正开始测，此时内核已经长期运行
        let mut socket = None;
        assert!(wait(|| {
            socket = silent.accept().ok();
            socket.is_some()
        }));
        let pid = cores()[0];
        println!("\nREADY {pid} {} {}", world.mock.id(), world.dir.display());
        thread::sleep(Duration::from_secs(60));
        return;
    }
    let mut host = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "proxies_latency_core_dies_with_ioswitch",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let ready = BufReader::new(host.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .find_map(|line| line.strip_prefix("READY ").map(str::to_owned))
        .expect("子进程没有开始测延迟");
    let mut parts = ready.splitn(3, ' ');
    let core: u32 = parts.next().unwrap().parse().unwrap();
    let mock = parts.next().unwrap();
    let dir = PathBuf::from(parts.next().unwrap());
    assert!(alive(core));

    host.kill().unwrap();
    host.wait().unwrap();
    let stopped = wait(|| !alive(core));
    // 模拟服务不归 ioswitch 管，由测试自己收尾
    let _ = Command::new("taskkill").args(["/F", "/PID", mock]).output();
    assert!(stopped, "ioswitch 被结束后临时内核仍在运行：{core}");
    remove(&dir);
}

/// 打开软件时只自动启动激活过的档案，启动不了时给出原因
#[test]
fn only_activated_profile_resumes_on_open() {
    let world = World::new();
    let file = |name: &str, node: &str| {
        let path = world.dir.join(name);
        let text = format!(
            "proxies:\n  - {{name: {node}, type: socks5, server: 127.0.0.1, port: {}}}\n",
            world.port("socks")
        );
        fs::write(&path, text).unwrap();
        path
    };
    let default = file("default.yaml", "甲");
    let chosen = file("chosen.yaml", "乙");
    let open = || {
        let dir = world.dir.clone();
        Core::open(
            dir.clone(),
            Some(default.clone()),
            Some(dir),
            world.settings.clone(),
        )
        .unwrap()
    };

    let core = open();
    assert!(!core.snapshot().resuming);
    let first = core.snapshot().proxies[0].id.clone();
    let second = import_file(&core, &chosen);
    let id = core.create_profile("工作", &second, "乙").unwrap();
    drop(core);

    // 新建后还没激活过，重新打开不启动，但记得导入过的代理
    let core = open();
    assert!(!core.snapshot().resuming);
    core.resume();
    assert_eq!(core.snapshot().manager.status, Status::Stopped);
    let names: Vec<_> = core
        .snapshot()
        .proxies
        .into_iter()
        .map(|it| it.name)
        .collect();
    assert_eq!(names, ["default", "chosen"]);
    core.activate(&id).unwrap();

    // 运行中来源文件变了，节点列表跟着变，不影响当前内核
    let running = core.snapshot().manager.endpoint;
    file("chosen.yaml", "丙");
    assert_eq!(proxy(&core, &second).nodes[0].name, "丙");
    assert_eq!(core.snapshot().manager.endpoint, running);
    core.stop().unwrap();
    drop(core);

    // 来源里已经没有这个节点，档案仍从自己的底稿启动
    let core = open();
    core.resume();
    assert_eq!(core.snapshot().manager.status, Status::Running);
    assert_eq!(core.snapshot().profiles[0].node, "乙");
    core.stop().unwrap();
    drop(core);

    // 底稿也没有了：显示失败原因，换一个节点就能恢复
    fs::remove_dir_all(world.settings.runtime_dir.join(&id)).unwrap();
    let core = open();
    core.resume();
    let failed = core.snapshot();
    assert_eq!(failed.manager.status, Status::Failed);
    assert!(failed.manager.error.unwrap().contains("乙"));
    assert!(!failed.resuming);
    core.set_line(&id, &first, "甲").unwrap();
    assert_eq!(core.snapshot().manager.status, Status::Running);
    core.stop().unwrap();
    assert_eq!(cores(), NONE);
}

/// 重新打开软件沿用原来的端口和密钥，被占用才更换。不同档案、不同节点互不共用
#[test]
fn reopening_keeps_ports_and_secret() {
    let world = World::new();
    let source = world.dir.join("nodes.yaml");
    let node = |name: &str| {
        format!(
            "  - {{name: {name}, type: socks5, server: 127.0.0.1, port: {}}}\n",
            world.port("socks")
        )
    };
    fs::write(&source, format!("proxies:\n{}{}", node("甲"), node("乙"))).unwrap();
    let open = || {
        Core::open(
            world.dir.clone(),
            Some(source.clone()),
            Some(world.dir.clone()),
            world.settings.clone(),
        )
        .unwrap()
    };
    let controller_of = |id: &str| -> Json {
        let file = world
            .settings
            .runtime_dir
            .join(id)
            .join("mihomo-controller.json");
        serde_json::from_slice(&fs::read(file).unwrap()).unwrap()
    };
    let at = |core: &Core| core.snapshot().manager.endpoint.unwrap();
    let ports = |at: Endpoint| (at.controller_port, at.proxy_port);

    let core = open();
    let proxy = core.snapshot().proxies[0].id.clone();
    let first = core.create_profile("一", &proxy, "甲").unwrap();
    core.activate(&first).unwrap();
    let old = at(&core);
    let saved = controller_of(&first);
    assert_eq!(saved["port"], old.controller_port);
    assert_eq!(saved["proxy_port"], old.proxy_port);
    assert_eq!(saved["secret"].as_str().unwrap(), world.secret());
    assert!(
        !serde_json::to_string(&core.snapshot())
            .unwrap()
            .contains(&world.secret()),
        "界面数据包含密钥"
    );
    core.stop().unwrap();
    drop(core);

    let core = open();
    core.resume();
    assert_eq!(ports(at(&core)), ports(old), "重新打开后端口变了");
    assert_ne!(at(&core).core_pid, old.core_pid);
    assert_eq!(controller_of(&first), saved);

    // 另一个档案用自己的端口和密钥，切回来仍是原来的
    let second = core.create_profile("二", &proxy, "甲").unwrap();
    core.activate(&second).unwrap();
    assert_ne!(at(&core).proxy_port, old.proxy_port);
    assert_ne!(controller_of(&second)["secret"], saved["secret"]);
    core.activate(&first).unwrap();
    assert_eq!(ports(at(&core)), ports(old));
    core.stop().unwrap();
    drop(core);

    // 端口被别的程序占用：换新端口和密钥，并记下来
    let taken = TcpListener::bind(("127.0.0.1", old.proxy_port)).unwrap();
    let core = open();
    core.resume();
    assert_eq!(core.snapshot().manager.status, Status::Running);
    assert_ne!(at(&core).proxy_port, old.proxy_port);
    assert_ne!(controller_of(&first)["secret"], saved["secret"]);
    drop(taken);

    // 换节点等于换线路，也重新生成
    let before = controller_of(&first);
    core.set_line(&first, &proxy, "乙").unwrap();
    assert_ne!(controller_of(&first)["secret"], before["secret"]);
    assert_ne!(controller_of(&first)["proxy_port"], before["proxy_port"]);

    core.delete_profile(&first).unwrap();
    assert!(!world.settings.runtime_dir.join(&first).exists());
    assert!(world.settings.runtime_dir.join(&second).exists());
    assert_eq!(cores(), NONE);
}

/// 第一次打开导入 Clash Verge 正在使用的配置，并跟随它的修改。已建档案不受切换影响
#[test]
fn default_source_follows_clash_verge() {
    let world = World::new();
    let clash = world.dir.join("clash");
    fs::create_dir_all(clash.join("profiles")).unwrap();
    let nodes = |name: &str, port: u16| {
        format!(
            "mixed-port: 7897\nproxies:\n  - {{name: {name}, type: socks5, server: 127.0.0.1, port: {port}}}\n"
        )
    };
    let select = |uid: &str| {
        let index = format!(
            "current: {uid}\nitems:\n  - {{uid: m, type: merge, name: null, file: m.yaml}}\n  - {{uid: a, type: local, name: 甲.yaml, file: a.yaml}}\n  - {{uid: b, type: local, name: 乙.yml, file: b.yaml}}\n"
        );
        fs::write(clash.join("profiles.yaml"), index).unwrap();
    };
    let open = |clash: Option<PathBuf>| {
        Core::open(world.dir.clone(), None, clash, world.settings.clone()).unwrap()
    };

    // 没装 Clash Verge，或没有启用订阅
    let empty = open(None).snapshot();
    assert!(empty.proxies.is_empty() && empty.importable.is_empty());
    select("null");
    let idle = open(Some(clash.clone())).snapshot();
    assert!(idle.proxies.is_empty());
    let names: Vec<_> = idle.importable.iter().map(|it| it.name.as_str()).collect();
    assert_eq!(names, ["甲", "乙"], "只列出能导入的，不带后缀");

    // 还没有合并后的配置时读原文件，有了就以合并后的为准
    let write = |file: &str, text: String| fs::write(clash.join(file), text).unwrap();
    write("profiles/a.yaml", nodes("原始", world.port("socks")));
    write("profiles/b.yaml", nodes("甲", 1));
    select("a");
    let core = open(Some(clash.clone()));
    let id = core.snapshot().proxies[0].id.clone();
    let first = proxy(&core, &id);
    assert_eq!((first.name.as_str(), first.kind), ("甲", "file"));
    assert_eq!(first.nodes[0].name, "原始");
    assert_eq!(core.snapshot().importable.len(), 1);
    write("clash-verge.yaml", nodes("甲", world.port("socks")));
    assert_eq!(proxy(&core, &id).nodes[0].name, "甲");
    let work = core.create_profile("工作", &id, "甲").unwrap();
    core.activate(&work).unwrap();
    let running = core.snapshot().manager.endpoint;

    // 在 Clash Verge 里切换配置，正在运行的内核不受影响，已读到的覆写也不会丢。
    // 新配置里有同名节点，也不能让旧档案换过去
    write("clash-verge.yaml", nodes("甲", 1));
    select("b");
    assert_eq!(proxy(&core, &id).nodes[0].name, "甲");
    assert_eq!(core.snapshot().manager.endpoint, running);
    core.stop().unwrap();
    core.activate(&work).unwrap();
    core.stop().unwrap();
    drop(core);

    // 写到一半的文件不会清空节点，Clash Verge 删掉后档案仍能启动
    write("clash-verge.yaml", nodes("甲", world.port("socks")));
    select("a");
    let core = open(Some(clash.clone()));
    write("clash-verge.yaml", "proxies: [".into());
    let half = proxy(&core, &id);
    assert!(half.error.is_none() && !half.nodes.is_empty());
    let broken = proxy(&core, &id);
    assert!(broken.error.is_some() && !broken.nodes.is_empty());
    fs::remove_dir_all(&clash).unwrap();
    core.resume();
    assert_eq!(core.snapshot().manager.status, Status::Running);

    // 路径填错时什么都不导入
    assert!(core.import_proxies(&[], "D:/没有这个文件.yaml").is_err());
    assert_eq!(core.snapshot().proxies.len(), 1);

    // 删掉自动导入的代理后，重新打开不再加回
    core.delete_profile(&work).unwrap();
    core.delete_proxy(&id).unwrap();
    drop(core);
    fs::create_dir_all(clash.join("profiles")).unwrap();
    write("profiles/a.yaml", nodes("原始", world.port("socks")));
    select("a");
    let core = open(Some(clash.clone()));
    assert!(core.snapshot().proxies.is_empty());
    assert_eq!(core.snapshot().importable.len(), 2);
    assert_eq!(cores(), NONE);
}

/// 档案和节点相互独立：换节点会停掉应用并重建内核，档案本身不变
#[test]
fn profile_keeps_identity_when_node_changes() {
    let world = World::new();
    let source = world.dir.join("nodes.yaml");
    fs::write(
        &source,
        format!(
            "proxies:\n  - {{name: 甲, type: socks5, server: 127.0.0.1, port: {}}}\n  - {{name: 乙, type: http, server: 127.0.0.1, port: {}}}\n  - {{name: 坏, type: http, server: 127.0.0.1, port: 1}}\n",
            world.port("socks"),
            world.port("http")
        ),
    )
    .unwrap();
    let open = || {
        Core::open(
            world.dir.clone(),
            Some(source.clone()),
            Some(world.dir.clone()),
            world.settings.clone(),
        )
        .unwrap()
    };
    let core = open();
    let first = core.snapshot();
    assert!(first.profiles.is_empty());
    let proxy = first.proxies[0].id.clone();
    assert!(core.create_profile("工作", "没有", "甲").is_err());
    assert!(core.create_profile("工作", &proxy, "不存在").is_err());
    assert!(core.create_profile("  ", &proxy, "甲").is_err());
    let work = core.create_profile(" 工作 ", &proxy, "甲").unwrap();
    assert!(
        core.create_profile("工作", &proxy, "乙").is_err(),
        "档案名不能重复"
    );
    let spare = core.create_profile("备用", &proxy, "甲").unwrap();
    let find = |id: &str| {
        let profiles = core.snapshot().profiles;
        profiles.into_iter().find(|p| p.id == id).unwrap()
    };
    assert_eq!(find(&work).name, "工作");

    // 没有运行时换节点只保存
    core.set_line(&spare, &proxy, "乙").unwrap();
    core.set_line(&spare, &proxy, "甲").unwrap();
    assert_eq!(core.snapshot().manager.status, Status::Stopped);

    core.activate(&work).unwrap();
    let first = core.snapshot();
    assert_eq!(first.current.as_deref(), Some(work.as_str()));
    assert_eq!(first.manager.profile.as_deref(), Some("工作"));
    let old = first.manager.endpoint.unwrap();

    // 界面上的 PowerShell 能启动。AI 客户端本期不提供
    let shell = core.launch("powershell").unwrap();
    assert_eq!(core.running_apps(), ["PowerShell 7"]);
    assert!(alive(old.core_pid) && alive(shell));
    assert!(core.launch("chatgpt").unwrap_err().contains("下期"));

    // 新节点解析失败时，正在运行的环境和已选节点都不变
    assert!(core.set_line(&work, &proxy, "不存在").is_err());
    assert_eq!(core.snapshot().manager.endpoint, Some(old));
    assert_eq!(find(&work).node, "甲");

    core.set_line(&work, &proxy, "乙").unwrap();
    let next = core.snapshot();
    assert_eq!(next.current.as_deref(), Some(work.as_str()));
    assert_eq!(next.manager.profile.as_deref(), Some("工作"));
    assert_eq!(find(&work).node, "乙");
    assert_eq!(find(&spare).node, "甲", "换节点影响了其他档案");
    assert!(!alive(old.core_pid) && next.manager.endpoint.unwrap() != old);
    assert!(!alive(shell) && core.running_apps().is_empty());
    let ports = [old.controller_port, old.proxy_port].map(|p| format!("127.0.0.1:{p}"));
    assert!(
        listeners().iter().all(|(addr, _)| !ports.contains(addr)),
        "换节点后旧端口仍在监听"
    );
    assert!(world.saw("http", "exit.test:443"));

    // 换到不可用节点后不退回旧节点，再换回可用节点即可恢复
    assert!(core.set_line(&work, &proxy, "坏").is_err());
    assert_eq!(core.snapshot().manager.status, Status::Failed);
    assert_eq!(find(&work).node, "坏");
    core.set_line(&work, &proxy, "甲").unwrap();
    assert_eq!(core.snapshot().manager.status, Status::Running);

    core.rename_profile(&work, "主力").unwrap();
    assert!(core.rename_profile(&work, "备用").is_err());
    core.delete_profile(&spare).unwrap();
    assert_eq!(core.snapshot().manager.status, Status::Running);

    // 重新打开后档案仍在，停止状态下仍记得上次用的档案
    core.stop().unwrap();
    drop(core);
    let core = open();
    let saved = core.snapshot();
    assert_eq!(saved.profiles.len(), 1);
    assert_eq!(
        (
            saved.profiles[0].name.as_str(),
            saved.profiles[0].node.as_str()
        ),
        ("主力", "甲")
    );
    assert_eq!(saved.current.as_deref(), Some(work.as_str()));
    // 激活过的档案重新打开后自动启动
    assert!(saved.resuming && saved.profiles[0].activated);
    core.resume();
    let resumed = core.snapshot();
    assert!(!resumed.resuming);
    assert_eq!(resumed.manager.status, Status::Running);
    core.delete_profile(&work).unwrap();
    assert_eq!(core.snapshot().manager.status, Status::Stopped);
    assert!(core.snapshot().profiles.is_empty() && core.snapshot().current.is_none());
    assert_eq!(cores(), NONE);
}

/// 订阅故意晚 1.5 秒返回时的启动时限，与正式版一致。CI 繁忙时加载要 5 秒多
const SLOW_TIMEOUT: Duration = Duration::from_secs(10);

#[test]
fn subscription_bootstraps_fixed_relay_without_source_cache() {
    let mut world = World::new();
    world.settings.timeout = SLOW_TIMEOUT;
    let manager = Manager::new(world.settings.clone());
    world.control("subscription=slow");
    let profile = subscription_profile(&world, "HTTP", 86400, false);
    assert!(
        world.control("")["subscription"]
            .as_array()
            .unwrap()
            .is_empty(),
        "导入列表时不应发起下载"
    );
    let at = activate(&manager, &profile, &[]);
    assert!(world.saw("subscription", "slow"));
    let state = manager.state();
    assert!(
        state
            .checks
            .iter()
            .any(|x| x.name == "订阅更新" && x.value == "每 24 小时，仅订阅下载直连")
    );
    assert!(
        !serde_json::to_string(&state)
            .unwrap()
            .contains("private-test-path")
    );
    assert_subscription_route(&world, at, "http", "b", "bootstrap.biz.test");
    assert!(!world.dir.join("original.yaml").exists());
}

#[test]
fn subscription_cannot_start_apps_before_first_valid_node() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let profile = subscription_profile(&world, "SOCKS", 86400, false);
    for state in ["missing", "direct", "reset"] {
        world.control(&format!("subscription={state}"));
        assert!(manager.activate(&profile, &[world.app("blocked")]).is_err());
        assert_eq!(manager.state().status, Status::Failed);
        assert!(world.saw("subscription", state));
        assert!(!world.saw("socks", "exit.test"));
        assert!(!world.dir.join("blocked.json").exists());
        assert!(!world.controller_saved());
        assert!(!manager.log_since(0).contains("private-test-path"));
    }
}

/// 来源缓存超过更新周期的档案，缓存里的中转是 relay_a
fn expired_profile(world: &World) -> Profile {
    let mut profile = subscription_profile(world, "SOCKS", 86400, true);
    fs::File::options()
        .write(true)
        .open(world.dir.join("original.yaml"))
        .unwrap()
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(86410))
        .unwrap();
    let config = ClashConfig::load(&world.dir.join("source.yaml"), world.dir.clone()).unwrap();
    profile.chain = config.chain("SOCKS").unwrap();
    profile
}

#[test]
fn subscription_expired_cache_prefers_refresh_then_falls_back() {
    // 来源缓存已过期。下载慢时等新节点，下载失败才沿用旧节点。
    for (state, relay) in [("slow", "b"), ("down", "a"), ("reset", "a")] {
        let mut world = World::new();
        if state == "slow" {
            world.settings.timeout = SLOW_TIMEOUT;
        }
        let manager = Manager::new(world.settings.clone());
        let profile = expired_profile(&world);
        world.control(&format!("subscription={state}"));
        let at = activate(&manager, &profile, &[]);
        assert!(world.saw("subscription", state));
        // 连同激活时的出口核对，没有请求用过另一个中转
        assert_subscription_route(&world, at, "socks", relay, "expired.biz.test");
        let relays = world.control("")["relay"].clone();
        assert!(
            relays
                .as_array()
                .unwrap()
                .iter()
                .all(|hop| hop.as_str().unwrap().starts_with(relay)),
            "{state}：{relays}"
        );
        let stale = manager
            .state()
            .checks
            .iter()
            .any(|x| x.name == "订阅更新" && x.value.contains("旧缓存"));
        assert_eq!(stale, relay == "a", "{state} 的界面提示不符");
    }
}

#[test]
fn subscription_expired_cache_still_rejects_invalid_lines() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let profile = expired_profile(&world);
    // 刷新成功但固定中转已消失或变成直连，或者下载失败且旧中转也不可用
    for query in [
        "subscription=missing",
        "subscription=direct",
        "subscription=reset&fail_relay=a",
    ] {
        world.control(query);
        assert!(
            manager.activate(&profile, &[world.app("blocked")]).is_err(),
            "{query}"
        );
        assert_eq!(manager.state().status, Status::Failed);
        assert!(!world.saw("socks", "exit.test") && !world.saw("direct", "exit.test"));
        assert!(!world.dir.join("blocked.json").exists());
        assert!(!world.controller_saved());
    }
}

#[test]
fn subscription_can_supply_the_exit_itself_and_refresh_expired_cache() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let mut profile = subscription_profile(&world, "中转 04", 86400, true);
    let cache = world.dir.join("original.yaml");
    fs::File::options()
        .write(true)
        .open(&cache)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(86410))
        .unwrap();
    let config = ClashConfig::load(&world.dir.join("source.yaml"), world.dir.clone()).unwrap();
    profile.chain = config.chain("中转 04").unwrap();
    world.control("subscription=edge");
    let at = activate(&manager, &profile, &[]);
    assert!(world.saw("subscription", "edge"));
    assert_eq!(via(at, "http://edge.biz.test/").1, "via-upstream");
    assert!(world.saw("http", "edge.biz.test:80"));
    assert!(!world.saw("dns", "edge.biz.test"));
    // 直接选中订阅成员时，实际日志的线路含带空格的组成员名称。
    let log = manager.log_since(0);
    let local_port = log
        .lines()
        .find_map(|line| {
            let (_, tail) = line.split_once("[TCP] 127.0.0.1:")?;
            tail.split_once(" --> exit.test:443 ")?.0.parse().ok()
        })
        .expect("缺少本次出口请求的日志");
    let rows = [ioswitch_desktop_lib::network::Connection {
        pid: std::process::id(),
        local_port,
        peer: (Ipv4Addr::LOCALHOST, at.proxy_port).into(),
    }];
    assert!(
        ioswitch_desktop_lib::network::observe::profile_request(&log, "exit.test", &rows).is_some()
    );
    assert!(
        world.running_config()["proxies"]
            .as_sequence()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn subscription_direct_is_scoped_to_the_downloader_and_survives_source_switch() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let mut profile = subscription_profile(&world, "SOCKS", 1, true);
    let file = world.dir.join("source.yaml");
    let source = fs::read_to_string(&file).unwrap().replacen(
        "http://127.0.0.1:",
        "http://subscription.test:",
        1,
    );
    let port = world.port("subscription");
    let target = format!("subscription.test:{port}");
    for (direct, blocked) in [(true, "site"), (false, "direct")] {
        let mut data = format!("mixed-port: {}\n{source}", world.port(blocked));
        if !direct {
            data = data.replacen("    proxy: DIRECT\n", "", 1);
        }
        fs::write(&file, data).unwrap();
        let config = ClashConfig::load(&file, world.dir.clone()).unwrap();
        manager.update_known_proxies(config.ports());
        profile.chain = config.chain("SOCKS").unwrap();
        let before = world.control("")["socks"].as_array().unwrap().len();
        // 日志跨多次启动追加，只看这一次的
        let start = manager.log_offset();
        let at = activate(&manager, &profile, &[]);
        let download = if direct {
            "仅订阅下载直连"
        } else {
            "经档案代理下载"
        };
        assert!(
            manager
                .state()
                .checks
                .iter()
                .any(|x| x.name == "订阅更新" && x.value.ends_with(download))
        );
        wait_for_subscription(&world, "a");
        let events = world.control("");
        let isp = &events["socks"].as_array().unwrap()[before..];
        assert_eq!(isp.iter().any(|x| x == &target), !direct, "下载线路不符");
        let log = manager.log_since(start);
        let route = if direct {
            "using DIRECT"
        } else {
            "using profile-proxy"
        };
        assert!(
            log.lines()
                .any(|line| line.contains(&target) && line.contains(route))
        );
        let offset = manager.log_offset();
        assert_eq!(via(at, &format!("http://{target}/business")).1, "business");
        assert!(
            manager
                .log_since(offset)
                .lines()
                .any(|line| line.contains(&target)
                    && line.contains("match Match using profile-proxy"))
        );
        assert!(!world.saw("subscription", "unexpected"));
        assert!(reject_ports(&world.running_config()).contains(&world.port(blocked)));
        let address = format!("127.0.0.1:{}", world.port(blocked));
        world.rejected(at, &format!("http://{address}/"), &address);
    }
}

/// 用 netstat 独立核对 UDP 绑定，返回 (本地地址, PID)
fn udp_bindings() -> Vec<(String, u32)> {
    let output = Command::new("netstat")
        .args(["-ano", "-p", "UDP"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let cells: Vec<_> = line.split_whitespace().collect();
            (cells.len() == 4 && cells[0] == "UDP")
                .then(|| (cells[1].into(), cells[3].parse().unwrap()))
        })
        .collect()
}

fn event_names(events: &Json, kind: &str) -> Vec<String> {
    events[kind]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap().to_owned())
        .collect()
}

/// 模拟服务的事件只追加：返回 after 相比 before 新增的条目
fn added(before: &Json, after: &Json, kind: &str) -> Vec<String> {
    let before = before[kind].as_array().unwrap().len();
    event_names(after, kind).split_off(before)
}

// ---- 配置与启动 ----

#[test]
fn generated_config_is_complete() {
    let world = World::new();
    let settings = Settings::new(core(), world.dir.join("run"), world.dir.join("core.log"));
    let text = render(
        &settings,
        &world.profile("A"),
        17991,
        17990,
        &"ab".repeat(32),
    )
    .unwrap();

    let file = world.dir.join("check.yaml");
    fs::write(&file, &text).unwrap();
    let check = Command::new(core())
        .arg("-t")
        .arg("-d")
        .arg(&world.dir)
        .arg("-f")
        .arg(&file)
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stdout)
    );

    let config: Yaml = serde_yaml_ng::from_str(&text).unwrap();
    let entry = config["listeners"].as_sequence().unwrap();
    assert_eq!(entry.len(), 1);
    assert_eq!(entry[0]["type"], "mixed");
    assert_eq!(entry[0]["listen"], "127.0.0.1");
    assert_eq!(entry[0]["port"], 17990);
    assert_eq!(entry[0]["udp"], false);
    assert!(entry[0]["users"].as_sequence().unwrap().is_empty());
    assert_eq!(entry[0]["rule"], "ioswitch-profile");
    assert_eq!(config["external-controller"], "127.0.0.1:17991");
    assert_eq!(
        config["log-level"].as_str(),
        Some(settings.log_level.as_str())
    );
    assert_eq!(config["log-level"], "info");
    let rules = sub_rules(&config);
    assert_eq!(rules.last().unwrap(), "MATCH,profile-proxy");
    assert!(!rules.contains(&"MATCH,REJECT".into()));
    for rule in &rules {
        if rule.contains("IP-CIDR") || rule.contains("IP-CIDR6") {
            assert!(
                rule.contains("no-resolve"),
                "IP 规则缺少 no-resolve：{rule}"
            );
        }
    }
    assert_eq!(
        config["rules"],
        serde_yaml_ng::from_str::<Yaml>("['MATCH,REJECT']").unwrap()
    );
    for node in config["proxies"].as_sequence().unwrap() {
        assert_eq!(node["ip-version"], "ipv4");
        assert_ne!(node["type"], "reject");
    }
    for key in [
        "default-nameserver",
        "proxy-server-nameserver",
        "direct-nameserver",
    ] {
        assert_eq!(config["dns"][key].as_sequence().unwrap(), &["system"]);
    }
    assert_eq!(
        config["dns"]["nameserver"].as_sequence().unwrap(),
        &[
            "https://1.1.1.1/dns-query#profile-proxy",
            "https://8.8.8.8/dns-query#profile-proxy",
        ]
    );
    assert_eq!(config["dns"]["enable"], true);
    assert_eq!(config["dns"]["ipv6"], false);
    assert_eq!(config["dns"]["listen"], "127.0.0.1:0");
    assert!(config["dns"].get("fallback").is_none());
    assert!(
        config.get("proxy-groups").is_none(),
        "不应生成策略组或 fallback"
    );
    assert!(!text.contains("example.invalid"));
    for key in ["port", "socks-port", "mixed-port"] {
        assert!(config.get(key).is_none(), "不应开启 {key}");
    }

    // 日志级别来自 Settings，非法值必须在启动前拒绝
    let mut custom = settings.clone();
    custom.log_level = "warning".into();
    let text = render(&custom, &world.profile("A"), 17991, 17990, &"ab".repeat(32)).unwrap();
    let custom: Yaml = serde_yaml_ng::from_str(&text).unwrap();
    assert_eq!(custom["log-level"], "warning");
    let mut invalid = settings.clone();
    invalid.log_level = "verbose".into();
    let error = render(
        &invalid,
        &world.profile("A"),
        17991,
        17990,
        &"ab".repeat(32),
    )
    .unwrap_err();
    assert!(matches!(error, Error::Config(_)), "{error}");
}

#[test]
fn missing_secret_aborts_start() {
    let world = World::new();
    let free = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    // 密钥为空、长度不对、非十六进制，以及控制地址或代理端口为空/相同，都必须在启动前中止
    let cases: [SecretCase; 7] = [
        (String::new, None),
        (|| "ab".into(), None),
        (|| "zz".repeat(32), None),
        (|| "ab".repeat(32), Some((0, 0))),
        (|| "ab".repeat(32), Some((0, free))),
        (|| "ab".repeat(32), Some((free, 0))),
        (|| "ab".repeat(32), Some((free, free))),
    ];
    for (make_secret, ports) in cases {
        let mut settings = world.settings.clone();
        settings.make_secret = make_secret;
        settings.preferred_ports = ports;
        let error = Manager::new(settings)
            .activate(&world.profile("A"), &[world.app("app")])
            .unwrap_err();
        assert!(matches!(error, Error::Config(_)), "{error}");
        assert_eq!(cores(), NONE, "{error} 时内核没有停止");
        assert!(!world.dir.join("app.json").exists(), "配置无效时启动了应用");
        assert!(!world.controller_saved(), "配置无效时保存了控制信息");
        assert!(
            world.control("")["socks"].as_array().unwrap().is_empty(),
            "配置无效时访问了上游"
        );
    }
}

#[test]
fn controller_requires_secret() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let port = activate(&manager, &world.profile("A"), &[]).controller_port;
    assert_eq!(controller(port, "/version", None).0, "401");
    assert_eq!(controller(port, "/version", Some("wrong")).0, "401");
    let (code, version) = controller(port, "/version", Some(&world.secret()));
    assert_eq!(code, "200");
    // 规则、日志格式和订阅行为都按这个版本核对过，换内核要重新验收
    assert_eq!(version["version"], "v1.19.33");
}

#[test]
fn running_config_matches_profile() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let profile = world.profile("A");
    let port = activate(&manager, &profile, &[]).controller_port;
    let config = controller(port, "/configs", Some(&world.secret())).1;
    assert_eq!(config["mode"], "rule");
    assert_eq!(config["ipv6"], false);
    assert_eq!(config["allow-lan"], false);
    assert_eq!(config["tun"]["enable"], false);
    assert_eq!(config["mixed-port"], 0, "不应开启顶层代理入口");
    let node = controller(port, "/proxies/profile-proxy", Some(&world.secret())).1;
    assert_eq!(node["type"], "Socks5");
    assert_eq!(node["name"], "profile-proxy");
    let configured = profile.chain[0].node["type"].as_str().unwrap();
    assert_eq!(configured, "socks5");
    assert!(
        node["type"]
            .as_str()
            .unwrap()
            .eq_ignore_ascii_case(configured),
        "节点类型与档案不一致：{} 对 {configured}",
        node["type"]
    );
}

/// HTTP 节点能通过类型核对，并真的经模拟 HTTP 上游转发
#[test]
fn http_node_type_matches_running_profile() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let profile = node_profile("A", "http", world.port("http"));
    let at = activate(&manager, &profile, &[]);
    let node = controller(
        at.controller_port,
        "/proxies/profile-proxy",
        Some(&world.secret()),
    )
    .1;
    assert!(
        node["type"]
            .as_str()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("http")),
        "运行节点类型不符：{}",
        node["type"]
    );
    assert_eq!(node["name"], "profile-proxy");
    assert_eq!(via(at, "http://plain.biz.test/").1, "via-upstream");
    assert!(
        world.saw("http", "plain.biz.test:80"),
        "HTTP 上游没有收到完整域名"
    );
    assert!(!world.saw("dns", "plain.biz.test") && !world.saw("doh", "plain.biz.test"));
}

/// 节点类型核对：direct/reject 能被内核加载，但绝不能作为档案代理；未知或缺失类型在 `-t` 就失败
#[test]
fn unsupported_node_types_block_activation() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let socks = world.port("socks");
    let cases = [
        ("direct", node_profile("A", "direct", socks), true),
        ("reject", node_profile("A", "reject", socks), true),
        ("mystery", node_profile("A", "mystery", socks), false),
    ];
    for (kind, profile, reached_core) in cases {
        let error = manager.activate(&profile, &[world.app("app")]).unwrap_err();
        if reached_core {
            assert!(
                matches!(&error, Error::Core(message) if message.contains("类型")),
                "{kind}：{error}"
            );
        } else {
            assert!(matches!(&error, Error::Config(_)), "{kind}：{error}");
        }
        let state = manager.state();
        assert_eq!(state.status, Status::Failed, "{kind}");
        assert!(state.error.is_some() && state.endpoint.is_none(), "{kind}");
        assert_eq!(cores(), NONE, "{kind} 时内核没有清理");
        assert!(!world.dir.join("app.json").exists(), "{kind} 时启动了应用");
        assert!(!world.controller_saved(), "{kind} 时保存了控制信息");
    }
    // 档案只用 IPv4，IPv6 地址的节点要说明原因
    let mut v6 = node_profile("A", "socks5", socks);
    v6.chain[0].node["server"] = "2001:db8::1".into();
    let error = manager.activate(&v6, &[]).unwrap_err().to_string();
    assert!(error.contains("IPv6"), "{error}");

    // 缺少类型的节点同样不能通过
    let mut missing = node_profile("A", "direct", socks);
    missing.chain[0]
        .node
        .as_mapping_mut()
        .unwrap()
        .remove("type");
    let error = manager.activate(&missing, &[world.app("app")]).unwrap_err();
    assert!(matches!(error, Error::Config(_)), "{error}");
    assert_eq!(cores(), NONE);

    // 对照：同一环境里 socks5 档案能正常激活并启动应用
    let at = activate(&manager, &world.profile("A"), &[world.app("app")]);
    let node = controller(
        at.controller_port,
        "/proxies/profile-proxy",
        Some(&world.secret()),
    )
    .1;
    assert_eq!(node["type"], "Socks5");
    world.app_dumps("app");
    manager.stop().unwrap();
}

#[test]
fn listeners_belong_to_core() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let at = activate(&manager, &world.profile("A"), &[]);
    let mut owned: Vec<_> = listeners()
        .into_iter()
        .filter(|(_, pid)| *pid == at.core_pid)
        .map(|x| x.0)
        .collect();
    let mut expected = [at.proxy_port, at.controller_port].map(|port| format!("127.0.0.1:{port}"));
    owned.sort();
    expected.sort();
    assert_eq!(owned, expected);

    // Listener 明确关闭 UDP，内核也不能另开 UDP 绑定绕过它
    let udp: Vec<_> = udp_bindings()
        .into_iter()
        .filter(|(_, pid)| *pid == at.core_pid)
        .collect();
    assert!(udp.is_empty(), "内核绑定了 UDP：{udp:?}");
    // 进程树按父 PID 查找。Windows 上的父进程退出后 PID 会被复用，
    // 它留下的旧子进程仍带着这个父 PID，只看内核自己，避免把无关进程算进来。
    let observed: Vec<_> = ioswitch_desktop_lib::network::udp_endpoints(vec![at.core_pid])
        .unwrap()
        .into_iter()
        .filter(|endpoint| endpoint.pid == at.core_pid)
        .collect();
    assert!(observed.is_empty(), "内核有 UDP 端点：{observed:?}");
}

#[test]
fn port_conflict_uses_new_ports() {
    for taken in ["controller", "proxy"] {
        let mut world = World::new();
        let occupant = TcpListener::bind("127.0.0.1:0").unwrap();
        let busy = occupant.local_addr().unwrap().port();
        let free = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        world.settings.preferred_ports = Some(if taken == "controller" {
            (busy, free)
        } else {
            (free, busy)
        });
        static SECRETS: AtomicUsize = AtomicUsize::new(0);
        SECRETS.store(0, Ordering::SeqCst);
        world.settings.make_secret =
            || format!("{:064x}", SECRETS.fetch_add(1, Ordering::SeqCst) + 1);

        let received = Arc::new(AtomicUsize::new(0));
        let counter = received.clone();
        let server = occupant.try_clone().unwrap();
        thread::spawn(move || {
            for stream in server.incoming().flatten() {
                let counter = counter.clone();
                thread::spawn(move || {
                    let mut stream = stream;
                    let mut buffer = [0; 1024];
                    while let Ok(size @ 1..) = stream.read(&mut buffer) {
                        counter.fetch_add(size, Ordering::SeqCst);
                    }
                });
            }
        });

        let manager = Manager::new(world.settings.clone());
        let at = activate(&manager, &world.profile("A"), &[]);
        assert!(
            at.controller_port != busy && at.proxy_port != busy,
            "{taken} 没有换端口"
        );
        assert!(
            SECRETS.load(Ordering::SeqCst) >= 2,
            "{taken} 冲突后没有更换密钥"
        );
        assert_eq!(
            received.load(Ordering::SeqCst),
            0,
            "{taken} 的占用者收到了数据"
        );

        // 对照：占用者仍在工作，计数有效
        TcpStream::connect(("127.0.0.1", busy))
            .unwrap()
            .write_all(b"x")
            .unwrap();
        assert!(wait(|| received.load(Ordering::SeqCst) == 1));
    }
}

#[test]
fn exit_mismatch_blocks_launch() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    for (mode, reason) in [
        ("198.51.100.7", "198.51.100.7"),
        ("2001:db8::1", "IPv4"),
        ("none", ""),
    ] {
        world.control(&format!("exit={mode}"));
        let error = manager
            .activate(&world.profile("A"), &[world.app("app")])
            .unwrap_err();
        assert!(
            matches!(&error, Error::Exit(m) if !m.is_empty() && m.contains(reason)),
            "{mode}：{error}"
        );
        assert_eq!(manager.state().status, Status::Failed);
        assert!(manager.state().error.is_some());
        assert_eq!(cores(), NONE, "{mode} 时内核没有停止");
        assert!(!world.dir.join("app.json").exists(), "{mode} 时启动了应用");
        assert!(!world.controller_saved());
    }
    // 对照：出口正确时同一应用可以启动
    world.control(&format!("exit={EXIT}"));
    activate(&manager, &world.profile("A"), &[world.app("app")]);
    world.app_dumps("app");
}

/// 首次出口探测失败但重试成功：激活成功，首次失败与重试结果都保留在诊断日志里
#[test]
fn exit_probe_first_failure_is_logged() {
    let world = World::new();
    world.control("exit_failures=1");
    let manager = Manager::new(world.settings.clone());
    let at = activate(&manager, &world.profile("A"), &[world.app("app")]);
    assert_eq!(manager.state().status, Status::Running);
    assert_eq!(manager.state().exit_ip, Some(EXIT.parse().unwrap()));
    assert_eq!(
        manager.state().endpoint.map(|endpoint| endpoint.core_pid),
        Some(at.core_pid)
    );
    let events = world.control("");
    assert_eq!(
        events["exit_failures"], 1,
        "模拟服务没有记录到首次失败：{events}"
    );
    let exit_hits = event_names(&events, "socks")
        .iter()
        .filter(|target| target.as_str() == "exit.test:443")
        .count();
    assert!(exit_hits >= 2, "首次失败后没有真正重试：{events}");
    let log = fs::read_to_string(&world.settings.probe_log_file).unwrap_or_default();
    let lines: Vec<_> = log.lines().collect();
    assert_eq!(lines.len(), 2, "出口探测日志不符合预期：{log}");
    assert!(
        lines[0].contains("stage=激活")
            && lines[0].contains("attempt=首次")
            && lines[0].contains("失败"),
        "{log}"
    );
    assert!(
        lines[1].contains("stage=激活")
            && lines[1].contains("attempt=重试")
            && lines[1].contains("成功"),
        "{log}"
    );
    assert!(!log.contains(&world.secret()), "出口探测日志包含密钥");
    world.app_dumps("app");
}

/// 两次出口探测都失败：错误消息和诊断日志都保留首次与重试原因，且不启动应用
#[test]
fn exit_probe_double_failure_reports_both_attempts() {
    let world = World::new();
    world.control("exit_failures=2");
    let manager = Manager::new(world.settings.clone());
    let error = manager
        .activate(&world.profile("A"), &[world.app("app")])
        .unwrap_err();
    let message = error.to_string();
    assert!(matches!(error, Error::Exit(_)), "{error}");
    assert!(
        message.contains("无法通过档案线路访问检测服务")
            && message.contains("首次尝试")
            && message.contains("重试"),
        "{message}"
    );
    assert_eq!(
        world.control("")["exit_failures"],
        2,
        "两次尝试没有都到达模拟服务"
    );
    let log = fs::read_to_string(&world.settings.probe_log_file).unwrap_or_default();
    assert_eq!(log.lines().count(), 2, "出口探测日志不符合预期：{log}");
    assert!(
        log.lines().any(|line| {
            line.contains("stage=激活") && line.contains("attempt=首次") && line.contains("失败")
        }),
        "{log}"
    );
    assert!(
        log.lines().any(|line| {
            line.contains("stage=激活") && line.contains("attempt=重试") && line.contains("失败")
        }),
        "{log}"
    );
    let state = manager.state();
    assert_eq!(state.status, Status::Failed);
    assert!(
        state
            .error
            .as_deref()
            .is_some_and(|error| error.contains("首次尝试") && error.contains("重试")),
        "{:?}",
        state.error
    );
    assert_eq!(cores(), NONE, "失败后内核没有停止");
    assert!(
        !world.dir.join("app.json").exists(),
        "出口核对失败时启动了应用"
    );
    assert!(!world.controller_saved());

    // 对照：失败次数用尽后，同一模拟服务能正常完成出口探测并启动应用
    activate(&manager, &world.profile("A"), &[world.app("app")]);
    world.app_dumps("app");
}

#[test]
fn app_env_points_to_listener() {
    // 启动应用前放入冲突变量，确认它们不会传下去
    let conflicts = [
        ("ALL_PROXY", "socks5://127.0.0.1:9"),
        ("FTP_PROXY", "http://127.0.0.1:9"),
        ("NO_PROXY", "*"),
        ("npm_config_proxy", "http://127.0.0.1:9"),
        ("npm_config_https_proxy", "http://127.0.0.1:9"),
        ("npm_config_noproxy", "*"),
        ("NODE_USE_ENV_PROXY", "0"),
    ];
    // SAFETY: 验收测试按单线程运行，此时没有其他线程读写环境变量
    conflicts
        .iter()
        .for_each(|(key, value)| unsafe { std::env::set_var(key, value) });
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    // 终端有自己的控制台，启动方式和普通应用不同，两种都要核对
    let script = format!(
        "node '{}' '{}'",
        support("app.mjs").display(),
        world.dir.join("shell").display()
    );
    let shell = App {
        name: "shell".into(),
        program: test_shell().into(),
        args: vec!["-NoProfile".into(), "-Command".into(), script],
        cwd: None,
        console: true,
    };
    let at = activate(&manager, &world.profile("A"), &[world.app("app"), shell]);
    let dumps = [world.app_dumps("app"), world.app_dumps("shell")].concat();
    // SAFETY: 同上
    conflicts
        .iter()
        .for_each(|(key, _)| unsafe { std::env::remove_var(key) });

    let proxy = format!("http://127.0.0.1:{}", at.proxy_port);
    for dump in dumps {
        let get = |name: &str| {
            let env = dump["env"].as_object().unwrap();
            env.iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str().unwrap())
        };
        assert_eq!(get("http_proxy"), Some(&*proxy));
        assert_eq!(get("https_proxy"), Some(&*proxy));
        for name in [
            "all_proxy",
            "ftp_proxy",
            "npm_config_proxy",
            "npm_config_https_proxy",
            "npm_config_noproxy",
        ] {
            assert_eq!(get(name), None, "{name}");
        }
        assert_eq!(get("NODE_USE_ENV_PROXY"), Some("1"));
        assert!(
            matches!(get("no_proxy"), None | Some("localhost,127.0.0.1")),
            "{:?}",
            get("no_proxy")
        );
    }
    manager.stop().unwrap();
}

/// 不传代理参数。若客户端没有使用 Listener，本机内网地址上的服务会返回 lan。
#[test]
fn ordinary_node_requests_obey_lan_policy() {
    let ip = lan_ip();
    let world = World::with_lan(Some(ip));
    let manager = Manager::new(world.settings.clone());
    let target = format!("{ip}:{}", world.port("lan_a"));
    let url = format!("http://{target}/");
    assert_eq!(curl(&["--noproxy", "*", &url]).1, "lan");
    activate(&manager, &world.profile("A"), &[]);
    for script in [
        "fetch(process.argv[1]).then(r => r.text()).then(console.log).catch(() => console.log('closed'))",
        "require('node:http').get(process.argv[1], r => r.pipe(process.stdout)).on('error', () => console.log('closed'))",
    ] {
        let offset = manager.log_offset();
        let output = manager
            .run_command(
                "node",
                &["-e".into(), script.into(), url.clone()],
                Duration::from_secs(10),
            )
            .unwrap();
        assert_eq!(output.code, Some(0), "{}", output.stderr);
        assert_ne!(
            output.stdout.trim(),
            "lan",
            "Node 直接访问了未授权的内网服务"
        );
        assert!(
            wait(|| manager
                .route_since(offset, &target)
                .is_some_and(|line| line.contains("REJECT"))),
            "没看到本次请求被 Listener 拒绝"
        );
    }
}

/// 对照：同一 Node 命令在关闭环境代理时直连内网服务，开启时被 Listener 拒绝
#[test]
fn node_env_off_reaches_lan_but_env_on_is_blocked() {
    let ip = lan_ip();
    let world = World::with_lan(Some(ip));
    let manager = Manager::new(world.settings.clone());
    let at = activate(&manager, &world.profile("A"), &[]);
    let target = format!("{ip}:{}", world.port("lan_a"));
    let url = format!("http://{target}/");
    assert_eq!(curl(&["--noproxy", "*", &url]).1, "lan");
    let proxy = format!("http://127.0.0.1:{}", at.proxy_port);
    for script in [
        "fetch(process.argv[1]).then(r => r.text()).then(console.log).catch(() => console.log('closed'))",
        "require('node:http').get(process.argv[1], r => r.pipe(process.stdout)).on('error', () => console.log('closed'))",
    ] {
        // 两次运行使用相同的命令和环境，只切换 NODE_USE_ENV_PROXY
        let run = |flag: &str| {
            let mut command = Command::new("node");
            command.args(["-e", script, url.as_str()]);
            for key in [
                "http_proxy",
                "https_proxy",
                "all_proxy",
                "no_proxy",
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "NO_PROXY",
                "NODE_USE_ENV_PROXY",
            ] {
                command.env_remove(key);
            }
            command
                .env("http_proxy", &proxy)
                .env("https_proxy", &proxy)
                .env("no_proxy", "localhost,127.0.0.1")
                .env("NODE_USE_ENV_PROXY", flag);
            let offset = manager.log_offset();
            let output = ioswitch_desktop_lib::network::run_observed(
                command,
                Duration::from_secs(10),
                || manager.state().status == Status::Running,
            )
            .unwrap();
            (offset, output)
        };

        let (offset, off) = run("0");
        assert_eq!(off.code, Some(0), "{}", off.stderr);
        assert_eq!(
            off.stdout.trim(),
            "lan",
            "NODE_USE_ENV_PROXY=0 时 Node 没有直连内网服务"
        );
        assert!(
            !manager
                .log_since(offset)
                .lines()
                .any(|line| line.contains(&target) && line.contains("REJECT")),
            "NODE_USE_ENV_PROXY=0 时请求仍进了 Listener"
        );

        let (offset, on) = run("1");
        assert_eq!(on.code, Some(0), "{}", on.stderr);
        assert_ne!(
            on.stdout.trim(),
            "lan",
            "NODE_USE_ENV_PROXY=1 时 Node 绕过了 Listener"
        );
        assert!(
            wait(|| manager
                .route_since(offset, &target)
                .is_some_and(|line| line.contains("REJECT"))),
            "NODE_USE_ENV_PROXY=1 时没看到本次请求被 Listener 拒绝"
        );
        assert!(!world.saw("socks", &target), "上游收到了内网目标 {target}");
    }
    manager.stop().unwrap();
}

fn test_shell() -> &'static Path {
    ioswitch_desktop_lib::app::powershell().expect("需要 PowerShell 7")
}

#[test]
fn stopping_profile_stops_shell_child() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let shell = App {
        name: "PowerShell 7".into(),
        program: test_shell().to_owned(),
        args: vec![
            "-NoProfile".into(),
            "-Command".into(),
            concat!(
                "node -e \"require('fs').writeFileSync('child.pid', String(process.pid));",
                "setTimeout(()=>process.exit(0),10000)\""
            )
            .into(),
        ],
        cwd: Some(world.dir.clone()),
        console: false,
    };
    activate(&manager, &world.profile("A"), &[shell]);
    let read_pid = || {
        fs::read_to_string(world.dir.join("child.pid"))
            .ok()?
            .parse::<u32>()
            .ok()
    };
    assert!(wait(|| read_pid().is_some()));
    let node = read_pid().unwrap();
    assert!(alive(node));
    manager.stop().unwrap();
    thread::sleep(Duration::from_millis(300));
    assert!(!alive(node), "档案停止后终端的子进程仍存活");
}

/// 在 Windows Terminal 里打开的终端不是 ioswitch 的子进程，也要带上代理变量，
/// 停止档案时一起关闭。PowerShell、cmd 和 Git Bash 各开一个，再用 conhost 当作用户选的
/// 其他终端程序开一个 PowerShell。
/// 会弹出窗口，需要显式运行：`pnpm test:rust windows_terminal -- --ignored`
#[test]
#[ignore = "会打开 Windows Terminal 窗口"]
fn windows_terminal_shell_is_managed() {
    let wt = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())
        .join(r"Microsoft\WindowsApps\wt.exe");
    assert!(fs::symlink_metadata(&wt).is_ok(), "需要 Windows Terminal");
    let world = World::new();
    let mut settings = world.settings.clone();
    settings.hide_console = false;
    let manager = Manager::new(settings);
    let at = activate(&manager, &world.profile("A"), &[]);
    // 用户在设置里选的常是商店的快捷方式，它和实际运行的路径不同
    let alias = wt.with_file_name("pwsh.exe");
    let pwsh = if fs::symlink_metadata(&alias).is_ok() {
        alias
    } else {
        test_shell().to_owned()
    };
    let bash = ioswitch_desktop_lib::app::git_bash().expect("需要 Git Bash");
    let windows_terminal = |name: &str| Host {
        program: wt.clone(),
        args: ["-w", "new", "--title", name, "--", Host::COMMAND]
            .map(String::from)
            .to_vec(),
    };
    // 设置里选“其他”、参数留空的情况：命令直接加在终端程序后面。系统自带的 conhost 也是这样用的
    let other = Host {
        program: PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join(r"System32\conhost.exe"),
        args: vec![],
    };
    let shells = [
        (
            Shell::PowerShell,
            "PowerShell 7",
            pwsh.clone(),
            vec!["-NoProfile", "-NoExit"],
            windows_terminal("PowerShell 7"),
        ),
        (
            Shell::Cmd,
            "Cmd",
            PathBuf::from(std::env::var_os("ComSpec").unwrap()),
            vec![],
            windows_terminal("Cmd"),
        ),
        (
            Shell::Bash,
            "Git Bash",
            bash,
            vec![],
            windows_terminal("Git Bash"),
        ),
        (
            Shell::PowerShell,
            "PowerShell 7（其他）",
            pwsh,
            vec!["-NoProfile", "-NoExit"],
            other,
        ),
    ];
    let proxy = format!("http://127.0.0.1:{}", at.proxy_port);
    let mut pids = vec![];
    for (kind, name, program, args, host) in shells {
        let app = App {
            name: name.into(),
            program: program.clone(),
            args: args.into_iter().map(String::from).collect(),
            cwd: Some(world.dir.clone()),
            console: true,
        };
        let pid = manager
            .launch_terminal(&app, kind, Some(&host), Some("US01"))
            .unwrap_or_else(|error| panic!("{name} 没有打开：{error}"));
        assert!(alive(pid), "{name} 已退出");
        let mut system = System::new();
        system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[Pid::from_u32(pid)]),
            true,
            ProcessRefreshKind::nothing()
                .with_environ(UpdateKind::Always)
                .with_exe(UpdateKind::Always),
        );
        let process = system.process(Pid::from_u32(pid)).expect("终端已退出");
        assert_eq!(
            process.exe().and_then(Path::file_name),
            program.file_name(),
            "{name} 接管的进程不对"
        );
        assert_ne!(
            process.parent().map(|parent| parent.as_u32()),
            Some(std::process::id()),
            "{name} 应由 Windows Terminal 启动"
        );
        // bash 的 export 只改它自己的环境表，系统里看到的还是启动时的，留给下面的子进程核对
        if kind != Shell::Bash {
            let env: Vec<String> = process
                .environ()
                .iter()
                .map(|item| item.to_string_lossy().to_lowercase())
                .collect();
            for expected in [
                format!("http_proxy={proxy}"),
                format!("https_proxy={proxy}"),
                "node_use_env_proxy=1".into(),
            ] {
                assert!(env.contains(&expected), "{name} 缺少 {expected}");
            }
        }
        pids.push(pid);
    }
    assert_eq!(
        manager.state().apps,
        ["PowerShell 7", "Cmd", "Git Bash", "PowerShell 7（其他）"]
    );
    let leftovers: Vec<_> = fs::read_dir(&world.dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("terminal-"))
        .collect();
    assert!(leftovers.is_empty(), "启动文件没有清理：{leftovers:?}");
    manager.stop().unwrap();
    assert!(
        wait(|| !pids.iter().any(|pid| alive(*pid))),
        "停止后终端仍在运行：{pids:?}"
    );
}

/// 同一档案里可以再开一个终端，停止时全部关闭
#[test]
fn second_terminal_opens_in_same_profile() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let shell = |name: &str| App {
        name: name.into(),
        program: test_shell().into(),
        args: vec![
            "-NoProfile".into(),
            "-Command".into(),
            format!(
                "node '{}' '{}'",
                support("app.mjs").display(),
                world.dir.join(name).display()
            ),
        ],
        cwd: None,
        console: true,
    };
    activate(&manager, &world.profile("A"), &[world.app("app")]);
    let mut pids = world.app_dumps("app").map(|dump| pid(&dump)).to_vec();
    for name in ["first", "second"] {
        pids.push(manager.launch(&shell(name)).unwrap());
        pids.extend(world.app_dumps(name).map(|dump| pid(&dump)));
    }
    assert_eq!(manager.state().apps.len(), 3);
    assert!(pids.iter().all(|pid| alive(*pid)));
    manager.stop().unwrap();
    assert!(
        wait(|| !pids.iter().any(|pid| alive(*pid))),
        "停止后仍有进程存活：{pids:?}"
    );
}

/// 真实 Store PowerShell 的 console:true 控制台：pwsh → node → node → node 全部随档案停止清理
#[test]
fn stopping_profile_stops_console_chain() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let chain = support("chain.mjs");
    let command = format!(
        "$PID | Set-Content -Encoding ascii 'pwsh.pid'; node '{}' '{}' 0",
        chain.display(),
        world.dir.display()
    );
    let shell = App {
        name: "PowerShell 7".into(),
        program: test_shell().to_owned(),
        args: vec!["-NoProfile".into(), "-Command".into(), command],
        cwd: Some(world.dir.clone()),
        console: true,
    };
    let at = activate(&manager, &world.profile("A"), &[shell]);
    let read_pid = |name: &str| {
        fs::read_to_string(world.dir.join(name))
            .ok()?
            .trim()
            .parse::<u32>()
            .ok()
    };
    let files = ["pwsh.pid", "chain-0.pid", "chain-1.pid", "chain-2.pid"];
    assert!(
        wait(|| files.iter().all(|name| read_pid(name).is_some())),
        "多级子进程没有全部启动"
    );
    let pids: Vec<u32> = files.map(|name| read_pid(name).unwrap()).to_vec();
    assert!(
        pids.iter().all(|pid| alive(*pid)),
        "启动后应有四层进程：{pids:?}"
    );
    // 核对父子链与创建顺序：测试进程 → pwsh → node → node → node
    let system = processes();
    let parent_of = |pid: u32| {
        system
            .process(Pid::from_u32(pid))
            .and_then(|process| process.parent())
            .map(|parent| parent.as_u32())
    };
    let started = |pid: u32| {
        system
            .process(Pid::from_u32(pid))
            .expect("进程已退出")
            .start_time()
    };
    assert_eq!(
        parent_of(pids[0]),
        Some(std::process::id()),
        "pwsh 应由测试进程直接启动"
    );
    assert_eq!(
        parent_of(pids[1]),
        Some(pids[0]),
        "node 0 的父进程应是 pwsh"
    );
    assert_eq!(
        parent_of(pids[2]),
        Some(pids[1]),
        "node 1 的父进程应是 node 0"
    );
    assert_eq!(
        parent_of(pids[3]),
        Some(pids[2]),
        "node 2 的父进程应是 node 1"
    );
    for pair in pids.windows(2) {
        assert!(
            started(pair[1]) >= started(pair[0]),
            "子进程创建时间早于父进程：{pids:?}"
        );
    }
    let unit = world.mock.id();
    assert_eq!(manager.state().status, Status::Running);
    manager.stop().unwrap();
    assert!(
        wait(|| !pids.iter().any(|pid| alive(*pid))),
        "档案停止后控制台进程链仍存活：{pids:?}"
    );
    // 对照：不相关的模拟服务进程不应被误杀
    assert!(alive(unit), "停止档案误杀了无关进程 {unit}");
    assert_eq!(cores(), NONE, "停止后内核没有退出");
    let ports = [at.proxy_port, at.controller_port].map(|port| format!("127.0.0.1:{port}"));
    assert!(
        wait(|| listeners().iter().all(|(addr, _)| !ports.contains(addr))),
        "停止后旧端口仍在监听：{ports:?}"
    );
    assert_eq!(manager.state().status, Status::Stopped);
}

#[test]
fn shell_child_connection_is_observed() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let peer = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let mut stream = None;
        assert!(wait(|| {
            stream = listener.accept().ok();
            stream.is_some()
        }));
        let (mut stream, source) = stream.unwrap();
        // Windows 上连接会沿用监听的非阻塞模式，请求还没到时会读失败
        stream.set_nonblocking(false).unwrap();
        let mut buf = [0u8; 1024];
        assert!(stream.read(&mut buf).unwrap() > 0);
        thread::sleep(Duration::from_millis(400));
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
        source.port()
    });
    let mut shell = Command::new(test_shell());
    shell.args([
        "-NoProfile",
        "-Command",
        &format!("curl.exe -s --noproxy '*' --max-time 5 http://{peer}/"),
    ]);
    let out = ioswitch_desktop_lib::network::run_observed(shell, Duration::from_secs(10), || true)
        .unwrap();
    assert_eq!(out.stdout.trim(), "ok");
    let port = server.join().unwrap();
    assert!(
        out.connections
            .unwrap()
            .iter()
            .any(|row| row.local_port == port && row.peer == peer)
    );
}

#[test]
fn secret_is_not_exposed() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let at = activate(&manager, &world.profile("A"), &[world.app("app")]);
    let secret = world.secret();
    assert_eq!(secret.len(), 64);
    let dumps = world.app_dumps("app");
    let system = processes();
    for pid in [at.core_pid, pid(&dumps[0]), pid(&dumps[1])] {
        let command = format!("{:?}", system.process(Pid::from_u32(pid)).unwrap().cmd());
        assert!(command.len() > 4, "没有读到命令行");
        assert!(!command.contains(&secret), "命令行包含密钥");
    }
    assert!(!format!("{dumps:?}").contains(&secret), "应用环境包含密钥");
    assert!(
        !fs::read_to_string(&world.settings.log_file)
            .unwrap()
            .contains(&secret),
        "日志包含密钥"
    );
    assert!(
        !serde_json::to_string(&manager.state())
            .unwrap()
            .contains(&secret),
        "界面数据包含密钥"
    );
    manager.stop().unwrap();
    // 配置停止后保留，但只有当前用户能读
    let file = world.run_dir().join("mihomo-controller.json");
    assert!(fs::read_to_string(&file).unwrap().contains(&secret));
    let acl = Command::new("icacls").arg(&file).output().unwrap();
    let acl = String::from_utf8_lossy(&acl.stdout).to_lowercase();
    let user = std::env::var("USERNAME").unwrap().to_lowercase();
    assert_eq!(acl.matches(":(").count(), 1, "其他用户也能访问：{acl}");
    assert!(acl.contains(&format!("\\{user}:(")), "{acl}");
}

// ---- 路由与 DNS ----

#[test]
fn external_domain_uses_profile() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let at = activate(&manager, &world.profile("A"), &[]);
    // 激活时的出口探测会留下一条 socks 事件，先记基线再比较新增事件
    let baseline = world.control("");
    assert!(
        world.saw("socks", "exit.test:443"),
        "出口探测没有经过档案线路"
    );
    let http = format!("http://127.0.0.1:{}", at.proxy_port);
    let socks = format!("socks5h://127.0.0.1:{}", at.proxy_port);
    let expected = [
        "plain.biz.test:80",
        "connect.biz.test:80",
        "socks.biz.test:80",
    ];
    for (host, args) in [
        ("plain.biz.test", vec!["-x", &http]),
        ("connect.biz.test", vec!["-x", &http, "-p"]),
        ("socks.biz.test", vec!["-x", &socks]),
    ] {
        let url = format!("http://{host}/");
        assert_eq!(
            curl(&[&args[..], &["--noproxy", "", &url]].concat()).1,
            "via-upstream",
            "{host}"
        );
        assert!(
            world.saw("socks", &format!("{host}:80")),
            "上游没有收到完整域名 {host}"
        );
    }
    let events = world.control("");
    let upstream = added(&baseline, &events, "socks");
    for target in expected {
        assert!(
            upstream.contains(&target.to_string()),
            "缺少上游连接 {target}：{upstream:?}"
        );
    }
    assert!(
        upstream
            .iter()
            .all(|target| expected.contains(&target.as_str())),
        "出现了预期之外的上游连接：{upstream:?}"
    );
    for kind in ["doh", "dns", "direct"] {
        assert!(
            added(&baseline, &events, kind).is_empty(),
            "请求外部域名时出现了额外的 {kind} 事件：{:?}",
            added(&baseline, &events, kind)
        );
    }
    assert!(!world.saw("dns", "biz.test"));
    assert!(!world.saw("doh", "biz.test"));
    assert!(!world.saw("direct", ""));
}

#[test]
fn node_hostname_uses_system_dns_but_new_business_names_reach_upstream() {
    let world = World::new();
    let mut profile = world.profile("A");
    profile.chain[0].node["server"] = "relay.test".into();
    let manager = Manager::new(world.settings.clone());
    let at = activate(&manager, &profile, &[]);
    assert!(world.saw("dns", "relay.test"));
    assert!(!world.saw("doh", "relay.test"));
    let new_domain = format!("new-{}.biz.test", at.proxy_port);
    for host in ["known.biz.test", "unknown.biz.test", &new_domain] {
        assert_eq!(via(at, &format!("http://{host}/")).1, "via-upstream");
        assert!(world.saw("socks", &format!("{host}:80")));
        assert!(!world.saw("dns", host) && !world.saw("doh", host));
    }
}

#[test]
fn loopback_service_is_reachable() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let at = activate(&manager, &world.profile("A"), &[]);
    let port = world.port("direct");
    for host in ["127.0.0.1", "localhost"] {
        assert_eq!(
            via(at, &format!("http://{host}:{port}/")),
            ("200".into(), "direct".into()),
            "{host}"
        );
    }
    assert!(!world.saw("socks", &format!(":{port}")));
}

#[test]
fn known_proxy_ports_are_rejected() {
    let mut world = World::new();
    let known = world.port("direct");
    world.settings.known_proxies = vec![known];
    let manager = Manager::new(world.settings.clone());
    let at = activate(&manager, &world.profile("A"), &[]);
    assert_eq!(
        curl(&["--noproxy", "*", &format!("http://127.0.0.1:{known}/")]).1,
        "direct"
    );
    assert_eq!(controller(at.controller_port, "/version", None).0, "401");
    for port in [known, at.proxy_port, at.controller_port] {
        for host in ["127.0.0.1", "localhost"] {
            world.rejected(
                at,
                &format!("http://{host}:{port}/"),
                &format!("{host}:{port}"),
            );
        }
    }
}

/// 配置来源变化后更新已知代理端口：下一次生成运行配置立即生效，旧端口恢复普通本机放行
#[test]
fn known_proxies_update_applies_to_next_activation() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let first = world.port("direct");
    let second = world.port("site");
    let first_url = format!("http://127.0.0.1:{first}/");
    let second_url = format!("http://127.0.0.1:{second}/");
    let expected_ports = |at: Endpoint, known: &[u16]| {
        let mut ports = known.to_vec();
        ports.extend([at.proxy_port, at.controller_port]);
        ports.sort_unstable();
        ports
    };
    // 对照：两个回环目标在档案外都能直连
    assert_eq!(curl(&["--noproxy", "*", &first_url]).1, "direct");
    assert_eq!(curl(&["--noproxy", "*", &second_url]).1, "via-upstream");

    // 初始没有已知端口：经 Listener 访问回环目标走普通本机放行
    let at = activate(&manager, &world.profile("A"), &[]);
    assert_eq!(
        reject_ports(&world.running_config()),
        expected_ports(at, &[])
    );
    assert_eq!(via(at, &first_url).1, "direct");
    assert_eq!(via(at, &second_url).1, "via-upstream");

    // 初始无端口 → 更新为 first：重新生成配置后包含新端口，并经 Listener 拒绝
    manager.update_known_proxies(vec![first]);
    let at = activate(&manager, &world.profile("A"), &[]);
    assert_eq!(
        reject_ports(&world.running_config()),
        expected_ports(at, &[first])
    );
    world.rejected(at, &first_url, &format!("127.0.0.1:{first}"));
    world.rejected(
        at,
        &format!("http://localhost:{first}/"),
        &format!("localhost:{first}"),
    );
    // 未被列入的 second 仍是普通本机放行
    assert_eq!(via(at, &second_url).1, "via-upstream");

    // 替换旧端口：first 从拒绝列表移除并恢复放行，second 改为拒绝
    manager.update_known_proxies(vec![second]);
    let at = activate(&manager, &world.profile("A"), &[]);
    assert_eq!(
        reject_ports(&world.running_config()),
        expected_ports(at, &[second])
    );
    world.rejected(at, &second_url, &format!("127.0.0.1:{second}"));
    world.rejected(
        at,
        &format!("http://localhost:{second}/"),
        &format!("localhost:{second}"),
    );
    assert_eq!(via(at, &first_url).1, "direct");
    manager.stop().unwrap();
}

#[test]
fn telemetry_is_rejected() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let at = activate(&manager, &world.profile("A"), &[]);
    assert_eq!(via(at, "https://datadoghq.com/").1, "via-upstream");
    assert!(
        world.saw("socks", "datadoghq.com:443"),
        "正向对照没有经过档案线路"
    );
    for host in TELEMETRY {
        world.rejected(at, &format!("https://{host}/"), host);
        assert!(!world.saw("socks", host), "上游收到了 {host}");
        assert!(
            !world.saw("dns", host) && !world.saw("doh", host),
            "遥测域名被解析了：{host}"
        );
    }
}

#[test]
fn ipv6_target_is_rejected() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let at = activate(&manager, &world.profile("A"), &[]);
    let local = format!("http://[::1]:{}/", world.port("direct6"));
    assert_eq!(curl(&["--noproxy", "*", &local]).1, "direct6");
    // curl 8.21 经代理访问 http://[::1] 时自己报错，不发请求。用 https 走 CONNECT 避开
    let tunnel = local.replace("http:", "https:");
    world.rejected(at, &tunnel, "::1");
    world.rejected(
        at,
        "https://[2606:4700:4700::1111]/",
        "2606:4700:4700::1111",
    );
}

#[test]
fn lan_is_denied_by_default() {
    let ip = lan_ip();
    let world = World::with_lan(Some(ip));
    let manager = Manager::new(world.settings.clone());
    let at = activate(&manager, &world.profile("A"), &[]);
    let target = format!("{ip}:{}", world.port("lan_a"));
    let url = format!("http://{target}/");
    assert_eq!(curl(&["--noproxy", "*", &url]).1, "lan");
    world.rejected(at, &url, &target);
    assert!(!world.saw("socks", &target));
}

#[test]
fn lan_allowlist_is_exact() {
    let ip = lan_ip();
    let world = World::with_lan(Some(ip));
    let manager = Manager::new(world.settings.clone());
    let [open, closed] = ["lan_a", "lan_b"].map(|name| format!("{ip}:{}", world.port(name)));
    let mut profile = world.profile("A");
    profile.lan = vec![LanRule {
        ip,
        port: world.port("lan_a"),
    }];

    let at = activate(&manager, &profile, &[]);
    assert_eq!(via(at, &format!("http://{open}/")).1, "lan");
    assert_eq!(
        curl(&["--noproxy", "*", &format!("http://{closed}/")]).1,
        "lan"
    );
    world.rejected(at, &format!("http://{closed}/"), &closed);
    // 同一端口、同一网段的另一个地址
    let [a, b, c, d] = ip.octets();
    let neighbor = format!("{}:{}", Ipv4Addr::new(a, b, c, d ^ 1), world.port("lan_a"));
    world.rejected(at, &format!("http://{neighbor}/"), &neighbor);
    assert!(
        sub_rules(&world.running_config())
            .iter()
            .any(|r| r.contains("NETWORK,TCP") && r.contains(&ip.to_string()))
    );

    let at = activate(&manager, &world.profile("B"), &[]);
    world.rejected(at, &format!("http://{open}/"), &open);
}

#[test]
fn doh_goes_through_profile() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let at = activate(&manager, &world.profile("A"), &[]);
    let (code, reply) = controller(
        at.controller_port,
        "/dns/query?name=lookup.biz.test&type=A",
        Some(&world.secret()),
    );
    assert_eq!(code, "200", "{reply}");
    assert!(reply.to_string().contains("198.51.100.10"), "{reply}");
    assert!(world.saw("doh", "lookup.biz.test"));
    assert!(world.saw("socks", "1.1.1.1:443") || world.saw("socks", "8.8.8.8:443"));
    assert!(!world.saw("dns", "lookup.biz.test"));
    system_dns_works(&world);
}

#[test]
fn doh_failure_has_no_fallback() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let at = activate(&manager, &world.profile("A"), &[]);
    world.control("doh=off");
    let (code, reply) = controller(
        at.controller_port,
        "/dns/query?name=broken.biz.test&type=A",
        Some(&world.secret()),
    );
    assert_eq!(code, "500", "{reply}");
    assert!(world.saw("socks", "1.1.1.1:443") && world.saw("socks", "8.8.8.8:443"));
    assert!(!world.saw("doh", "broken.biz.test"));
    assert!(!world.saw("dns", "broken.biz.test"));
    system_dns_works(&world);
}

/// 用当前档案的 Controller 查询一个 A 记录
fn dns_query(world: &World, at: Endpoint, name: &str) -> (String, Json) {
    controller(
        at.controller_port,
        &format!("/dns/query?name={name}&type=A"),
        Some(&world.secret()),
    )
}

/// 唯一业务域名只应出现在 DoH 事件里，不能被系统 DNS、上游或直连目标看到
fn assert_only_doh(world: &World, name: &str) {
    let events = world.control("");
    for kind in ["dns", "socks", "direct"] {
        assert!(
            event_names(&events, kind)
                .iter()
                .all(|item| !item.contains(name)),
            "{name} 出现在 {kind} 事件里：{events}"
        );
    }
}

/// DoH 按解析器核对：双可用、只关 CF、只关 Google、双关都不回退系统 DNS。
/// 每个场景使用独立档案，避免复用上一场景留下的 DoH 隧道影响判断。
#[test]
fn doh_fails_over_between_resolvers() {
    // 双 DoH 可用：每轮换唯一域名，至少一台解析器收到
    {
        let world = World::new();
        let manager = Manager::new(world.settings.clone());
        let at = activate(&manager, &world.profile("A"), &[]);
        for round in 0..3 {
            let name = format!("both-{round}-{}.biz.test", at.proxy_port);
            let (code, reply) = dns_query(&world, at, &name);
            assert_eq!(code, "200", "第 {round} 轮：{reply}");
            assert!(
                reply.to_string().contains("198.51.100.10"),
                "第 {round} 轮：{reply}"
            );
            assert_only_doh(&world, &name);
            let events = world.control("");
            assert!(
                event_names(&events, "doh_cf").contains(&name)
                    || event_names(&events, "doh_google").contains(&name),
                "第 {round} 轮两台 DoH 都没收到 {name}：{events}"
            );
        }
        system_dns_works(&world);
    }

    // 只关 CF：仍由 Google 解析成功，CF 不收到
    {
        let world = World::new();
        world.control("doh_off=cf");
        let manager = Manager::new(world.settings.clone());
        let at = activate(&manager, &world.profile("A"), &[]);
        for round in 0..2 {
            let name = format!("cf-down-{round}-{}.biz.test", at.proxy_port);
            let (code, reply) = dns_query(&world, at, &name);
            assert_eq!(
                code, "200",
                "第 {round} 轮 CF 不可用时没有回退到 Google：{reply}"
            );
            assert!(
                reply.to_string().contains("198.51.100.10"),
                "第 {round} 轮：{reply}"
            );
            assert_only_doh(&world, &name);
            let events = world.control("");
            assert!(
                event_names(&events, "doh_google").contains(&name),
                "第 {round} 轮 Google 没有收到 {name}：{events}"
            );
            assert!(
                !event_names(&events, "doh_cf").contains(&name),
                "第 {round} 轮 CF 已停用却仍收到 {name}：{events}"
            );
        }
        system_dns_works(&world);
    }

    // 只关 Google：仍由 Cloudflare 解析成功，Google 不收到
    {
        let world = World::new();
        world.control("doh_off=google");
        let manager = Manager::new(world.settings.clone());
        let at = activate(&manager, &world.profile("A"), &[]);
        for round in 0..2 {
            let name = format!("google-down-{round}-{}.biz.test", at.proxy_port);
            let (code, reply) = dns_query(&world, at, &name);
            assert_eq!(
                code, "200",
                "第 {round} 轮 Google 不可用时没有回退到 Cloudflare：{reply}"
            );
            assert!(
                reply.to_string().contains("198.51.100.10"),
                "第 {round} 轮：{reply}"
            );
            assert_only_doh(&world, &name);
            let events = world.control("");
            assert!(
                event_names(&events, "doh_cf").contains(&name),
                "第 {round} 轮 Cloudflare 没有收到 {name}：{events}"
            );
            assert!(
                !event_names(&events, "doh_google").contains(&name),
                "第 {round} 轮 Google 已停用却仍收到 {name}：{events}"
            );
        }
        system_dns_works(&world);
    }

    // 双关：两台都不可用，查询失败且不回退系统 DNS
    {
        let world = World::new();
        world.control("doh_off=both");
        let manager = Manager::new(world.settings.clone());
        let at = activate(&manager, &world.profile("A"), &[]);
        for round in 0..2 {
            let name = format!("all-down-{round}-{}.biz.test", at.proxy_port);
            let (code, reply) = dns_query(&world, at, &name);
            assert_eq!(code, "500", "第 {round} 轮：{reply}");
            assert_only_doh(&world, &name);
            assert!(
                !event_names(&world.control(""), "doh").contains(&name),
                "第 {round} 轮 DoH 停用后仍收到 {name}"
            );
        }
        let events = world.control("");
        let socks = event_names(&events, "socks");
        assert!(
            socks.iter().any(|item| item == "1.1.1.1:443")
                && socks.iter().any(|item| item == "8.8.8.8:443"),
            "两台 DoH 没有都被尝试：{events}"
        );
        system_dns_works(&world);
    }
}

/// 只配置一台 DoH 时重复查询：每轮只走该解析器、每轮一次查询，无回退或系统 DNS 泄漏
#[test]
fn doh_single_resolver_configs_repeat() {
    for (label, server, resolver, peer, other) in [
        (
            "cf",
            "https://1.1.1.1/dns-query#profile-proxy&skip-cert-verify=true",
            "doh_cf",
            "1.1.1.1:443",
            "doh_google",
        ),
        (
            "google",
            "https://8.8.8.8/dns-query#profile-proxy&skip-cert-verify=true",
            "doh_google",
            "8.8.8.8:443",
            "doh_cf",
        ),
    ] {
        let world = World::new();
        let mut settings = world.settings.clone();
        settings.nameservers = vec![server.to_string()];
        let manager = Manager::new(settings);
        let at = activate(&manager, &world.profile("A"), &[]);
        for round in 0..3 {
            let name = format!("single-{label}-{round}-{}.biz.test", at.proxy_port);
            let (code, reply) = controller(
                at.controller_port,
                &format!("/dns/query?name={name}&type=A"),
                Some(&world.secret()),
            );
            assert_eq!(code, "200", "{label} 第 {round} 轮：{reply}");
            assert!(
                reply.to_string().contains("198.51.100.10"),
                "{label} 第 {round} 轮：{reply}"
            );
            let events = world.control("");
            let received = event_names(&events, resolver);
            assert!(
                received.contains(&name),
                "{label} 第 {round} 轮解析器没有收到 {name}：{events}"
            );
            assert_eq!(
                received
                    .iter()
                    .filter(|item| item.as_str() == name.as_str())
                    .count(),
                1,
                "{label} 第 {round} 轮查询次数不是 1：{events}"
            );
            assert!(
                !event_names(&events, other).contains(&name),
                "{label} 第 {round} 轮未配置的解析器收到了 {name}：{events}"
            );
            assert!(
                event_names(&events, "socks")
                    .iter()
                    .any(|item| item == peer),
                "{label} 第 {round} 轮没有经代理连接 {peer}"
            );
            for kind in ["dns", "socks", "direct"] {
                assert!(
                    event_names(&events, kind)
                        .iter()
                        .all(|item| !item.contains(name.as_str())),
                    "{label} 第 {round} 轮 {kind} 收到了 {name}：{events}"
                );
            }
        }
        system_dns_works(&world);
    }
}

/// 对照：模拟系统 DNS 可用，收到查询时会留下记录
fn system_dns_works(world: &World) {
    let query = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x07control\x04test\0\0\x01\0\x01";
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .send_to(query, ("127.0.0.1", world.port("dns")))
        .unwrap();
    assert!(wait(|| world.saw("dns", "control.test")));
}

// ---- 故障与切档 ----

#[test]
fn upstream_down_never_direct() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let at = activate(&manager, &world.profile("A"), &[]);
    // 系统 DNS 会把这个域名解析到 127.0.0.1，一旦回退直连，直连目标就会收到请求
    let url = format!("http://fallback.test:{}/", world.port("direct"));
    assert_eq!(via(at, &url).1, "via-upstream");
    world.control("socks=off");
    for _ in 0..3 {
        let (code, body) = via(at, &url);
        assert!(!code.starts_with('2') && body.is_empty(), "{code} {body}");
    }
    assert!(!world.saw("direct", "") && !world.saw("dns", "fallback.test"));
    // 线路恢复后不用重启内核，新请求直接可用
    world.control("socks=on");
    assert_eq!(via(at, &url).1, "via-upstream");
    assert_eq!(manager.state().endpoint, Some(at));
    assert_eq!(
        curl(&[
            "--noproxy",
            "*",
            &format!("http://127.0.0.1:{}/", world.port("direct"))
        ])
        .1,
        "direct"
    );
}

#[test]
fn ordinary_children_fail_when_profile_upstream_closes() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    activate(&manager, &world.profile("A"), &[]);
    let url = format!("http://fallback.test:{}/", world.port("direct"));
    let clients = [
        ("curl.exe", vec!["-fsS", "--max-time", "5", &url]),
        (
            "python",
            vec![
                "-c",
                "import sys,urllib.request as r; print(r.urlopen(sys.argv[1],timeout=5).read().decode())",
                &url,
            ],
        ),
        (
            "node",
            vec![
                "-e",
                "fetch(process.argv[1]).then(async r=>{if(!r.ok)throw Error();console.log(await r.text())}).catch(()=>process.exitCode=1)",
                &url,
            ],
        ),
        (
            "node",
            vec![
                "-e",
                "require('node:http').get(process.argv[1],r=>{if(r.statusCode!==200)process.exitCode=1;r.pipe(process.stdout)}).on('error',()=>process.exitCode=1)",
                &url,
            ],
        ),
    ];
    for online in [true, false] {
        if !online {
            world.control("socks=off");
        }
        for (program, args) in &clients {
            let offset = manager.log_offset();
            let args = args.iter().map(|v| v.to_string()).collect::<Vec<_>>();
            let out = manager
                .run_command(program, &args, Duration::from_secs(10))
                .unwrap();
            if online {
                assert_eq!(out.code, Some(0), "{program} {}", out.stderr);
                assert_eq!(out.stdout.trim(), "via-upstream");
            } else {
                assert_ne!(out.code, Some(0), "{program} 上游关闭后仍成功");
                assert!(!out.stdout.contains("direct"));
            }
            assert!(
                wait(|| manager
                    .log_since(offset)
                    .lines()
                    .any(|l| l.contains("fallback.test:") && l.contains("profile-proxy"))),
                "{program} 未经档案入口"
            );
        }
    }
    assert!(!world.saw("direct", "") && !world.saw("dns", "fallback.test"));
}

#[test]
fn core_exit_stops_apps() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let at = activate(&manager, &world.profile("A"), &[world.app("app")]);
    let pids = world.app_dumps("app").map(|dump| pid(&dump));
    assert!(pids.iter().all(|pid| alive(*pid)));

    Command::new("taskkill")
        .args(["/F", "/PID", &at.core_pid.to_string()])
        .output()
        .unwrap();
    assert!(
        wait(|| manager.state().status == Status::Failed),
        "没有发现内核退出"
    );
    assert!(
        wait(|| !pids.iter().any(|pid| alive(*pid))),
        "受管应用仍在运行"
    );
    assert!(manager.state().error.is_some() && manager.state().endpoint.is_none());

    // 恢复时重新核对出口，而不是直接沿用上次的结果
    world.control("exit=198.51.100.7");
    assert!(matches!(
        manager.activate(&world.profile("A"), &[]),
        Err(Error::Exit(_))
    ));
    world.control(&format!("exit={EXIT}"));
    assert_ne!(
        activate(&manager, &world.profile("A"), &[]).core_pid,
        at.core_pid
    );
}

/// ioswitch 被强制结束时来不及清理，内核和应用也不能留在后台
#[test]
fn killing_ioswitch_stops_core_and_apps() {
    const CHILD: &str = "IOSWITCH_TEST_CHILD";
    if std::env::var_os(CHILD).is_some() {
        // 由下面的父进程启动，扮演 ioswitch，激活后等着被结束
        let world = World::new();
        let manager = Manager::new(world.settings.clone());
        let at = activate(&manager, &world.profile("A"), &[world.app("app")]);
        let [app, child] = world.app_dumps("app").map(|dump| pid(&dump));
        println!(
            "\nREADY {} {} {app} {child} {}",
            at.core_pid,
            world.mock.id(),
            world.dir.display()
        );
        thread::sleep(Duration::from_secs(60));
        return;
    }
    let mut host = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "killing_ioswitch_stops_core_and_apps",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let ready = BufReader::new(host.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok)
        .find_map(|line| line.strip_prefix("READY ").map(str::to_owned))
        .expect("子进程没有激活档案");
    let mut parts = ready.splitn(5, ' ');
    let mut next = || parts.next().unwrap().parse::<u32>().unwrap();
    let [core, mock, app, child] = [next(), next(), next(), next()];
    let dir = PathBuf::from(parts.next().unwrap());
    assert!([core, app, child].iter().all(|pid| alive(*pid)));

    host.kill().unwrap();
    host.wait().unwrap();
    let stopped = wait(|| [core, app, child].iter().all(|pid| !alive(*pid)));
    // 模拟服务不归 ioswitch 管，由测试自己收尾
    let _ = Command::new("taskkill")
        .args(["/F", "/PID", &mock.to_string()])
        .output();
    assert!(stopped, "ioswitch 被结束后仍有进程存活：{ready}");
    remove(&dir);
}

/// 退出时勾了“不再提醒”，重开后仍然记得，设置页可以改回来
#[test]
fn quit_confirmation_is_remembered() {
    let world = World::new();
    let core = world.open();
    assert!(core.confirm_quit() && core.snapshot().confirm_quit);
    core.set_confirm_quit(false).unwrap();
    drop(core);
    let core = world.open();
    assert!(!core.confirm_quit() && !core.snapshot().confirm_quit);
    core.set_confirm_quit(true).unwrap();
    drop(core);
    assert!(world.open().confirm_quit());
}

/// 线路迟迟没有回应时从托盘退出，不必等启动流程超时
#[test]
fn quitting_while_starting_does_not_wait() {
    let mut world = World::new();
    world.settings.timeout = Duration::from_secs(8);
    // 接受连接但从不回应的线路
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut profile = world.profile("A");
    profile.chain[0].node["port"] = silent.local_addr().unwrap().port().into();
    let manager = Arc::new(Manager::new(world.settings.clone()));
    let starting = manager.clone();
    let task = thread::spawn(move || starting.activate(&profile, &[]));
    assert!(wait(|| !cores().is_empty()), "内核没有启动");
    assert_eq!(manager.state().status, Status::Starting);

    let begin = Instant::now();
    manager.shutdown();
    assert!(begin.elapsed() < Duration::from_secs(2), "退出等了启动流程");
    assert!(task.join().unwrap().is_err());

    // 正常运行时退出，应用和内核都要停掉
    activate(&manager, &world.profile("A"), &[world.app("app")]);
    let pids = world.app_dumps("app").map(|dump| pid(&dump));
    manager.shutdown();
    assert!(wait(|| !pids.iter().any(|pid| alive(*pid))));
    assert_eq!(cores(), NONE);
}

/// 激活前、运行中和停止后各取一次本机网络设置，三次必须一致。应用自己不采集，也不写 host.json。
#[test]
fn activation_preserves_host_network_settings() {
    let snapshot = || {
        let out = Command::new(test_shell())
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                include_str!("support/host-network.ps1"),
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "未执行，无法读取本机网络设置");
        let data: Json = serde_json::from_slice(&out.stdout).expect("宿主机网络快照无效");
        for key in ["proxy", "env", "adapters"] {
            assert!(
                data[key].as_str().is_some_and(|v| v.len() == 64),
                "快照缺少 {key}"
            );
        }
        data
    };
    let before = snapshot();
    let world = World::new();
    let core = world.open();
    let file = world.dir.join("host-test.yaml");
    fs::write(&file, proxies(&[node("甲", "socks5", world.port("socks"))])).unwrap();
    let proxy = import_file(&core, &file);
    let id = core.create_profile("工作", &proxy, "甲").unwrap();
    core.activate(&id).unwrap();
    let running = snapshot();
    core.stop().unwrap();
    assert_eq!(before, running, "激活档案改变了本机网络设置");
    assert_eq!(before, snapshot(), "停止档案改变了本机网络设置");
    assert!(!world.dir.join("host.json").exists());
}

/// Controller 运行期失联：先确认正常，再置为失败，应用、内核和旧监听全部清理
#[test]
fn controller_loss_stops_profile() {
    let world = World::new();
    let fail = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    let probe: ControllerProbe = {
        let fail = fail.clone();
        let calls = calls.clone();
        Arc::new(move |_at: Endpoint, _secret: &str| {
            calls.fetch_add(1, Ordering::SeqCst);
            if fail.load(Ordering::SeqCst) {
                Err("模拟 Controller 管理接口失联".into())
            } else {
                Ok(())
            }
        })
    };
    let manager = Manager::with_controller_probe(world.settings.clone(), probe);
    let at = activate(&manager, &world.profile("A"), &[world.app("app")]);
    let pids = world.app_dumps("app").map(|dump| pid(&dump));
    // 先确认正常运行：watch 已多次通过注入的检查
    assert!(
        wait(|| calls.load(Ordering::SeqCst) >= 2),
        "运行期没有检查 Controller"
    );
    assert_eq!(manager.state().status, Status::Running);
    assert!(alive(at.core_pid) && pids.iter().all(|pid| alive(*pid)));

    fail.store(true, Ordering::SeqCst);
    assert!(
        wait(|| manager.state().status == Status::Failed),
        "Controller 失联后没有转为失败：{:?}",
        manager.state()
    );
    let state = manager.state();
    let error = state.error.expect("失败状态缺少原因");
    assert!(
        error.contains("管理接口") || error.contains("Controller"),
        "错误原因没有指出 Controller 失联：{error}"
    );
    assert!(state.endpoint.is_none(), "失败后仍显示端点");
    assert!(
        wait(|| !pids.iter().any(|pid| alive(*pid))),
        "Controller 失联后受管应用仍存活：{pids:?}"
    );
    assert_eq!(cores(), NONE, "Controller 失联后内核没有停止");
    let ports = [at.proxy_port, at.controller_port].map(|port| format!("127.0.0.1:{port}"));
    assert!(
        wait(|| listeners()
            .iter()
            .all(|(addr, pid)| !ports.contains(addr) && *pid != at.core_pid)),
        "Controller 失联后旧监听仍在：{ports:?}"
    );
    let before = calls.load(Ordering::SeqCst);
    thread::sleep(Duration::from_millis(1200));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        before,
        "失败后仍在轮询 Controller"
    );
    manager.stop().unwrap();
    assert_eq!(manager.state().status, Status::Stopped);
}

/// 对照：Controller 检查一直成功时，档案保持 Running 且应用、内核存活
#[test]
fn healthy_controller_probe_keeps_profile_running() {
    let world = World::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let probe: ControllerProbe = {
        let calls = calls.clone();
        Arc::new(move |_at: Endpoint, _secret: &str| {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
    };
    let manager = Manager::with_controller_probe(world.settings.clone(), probe);
    let at = activate(&manager, &world.profile("A"), &[world.app("app")]);
    let pids = world.app_dumps("app").map(|dump| pid(&dump));
    assert!(
        wait(|| calls.load(Ordering::SeqCst) >= 3),
        "运行期没有持续检查 Controller"
    );
    thread::sleep(Duration::from_millis(1200));
    let state = manager.state();
    assert_eq!(state.status, Status::Running, "{state:?}");
    assert_eq!(
        state.endpoint.map(|endpoint| endpoint.core_pid),
        Some(at.core_pid)
    );
    assert!(alive(at.core_pid), "健康检查误停了内核");
    assert!(pids.iter().all(|pid| alive(*pid)), "健康检查误停了应用");
    assert_eq!(cores(), vec![at.core_pid]);
    manager.stop().unwrap();
    assert!(
        wait(|| !pids.iter().any(|pid| alive(*pid))),
        "停止后应用仍存活"
    );
    assert_eq!(cores(), NONE);
}

/// 管理接口偶尔一两次没有响应时，不能结束用户正在运行的应用
#[test]
fn controller_brief_failures_keep_profile_running() {
    let world = World::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let probe: ControllerProbe = {
        let calls = calls.clone();
        Arc::new(move |_at: Endpoint, _secret: &str| {
            // 每三次里连续失败两次，其间的成功必须让计数清零
            if calls.fetch_add(1, Ordering::SeqCst).is_multiple_of(3) {
                Ok(())
            } else {
                Err("模拟 Controller 短暂无响应".into())
            }
        })
    };
    let manager = Manager::with_controller_probe(world.settings.clone(), probe);
    let at = activate(&manager, &world.profile("A"), &[world.app("app")]);
    let pids = world.app_dumps("app").map(|dump| pid(&dump));
    wait(|| calls.load(Ordering::SeqCst) >= 7 || manager.state().status == Status::Failed);
    let state = manager.state();
    assert_eq!(state.status, Status::Running, "{state:?}");
    assert!(alive(at.core_pid) && pids.iter().all(|pid| alive(*pid)));
}

#[test]
fn runtime_exit_change_stops_profile() {
    let mut world = World::new();
    world.settings.exit_interval = Duration::from_secs(1);
    let manager = Manager::new(world.settings.clone());
    let at = activate(&manager, &world.profile("A"), &[world.app("app")]);
    let pids = world.app_dumps("app").map(|dump| pid(&dump));

    // 检测服务暂时不可用不算出口变化，应用继续运行
    world.control("exit=none");
    assert!(wait(|| {
        fs::read_to_string(&world.settings.probe_log_file)
            .is_ok_and(|log| log.matches("stage=运行期 attempt=重试 失败").count() >= 2)
    }));
    assert_eq!(manager.state().status, Status::Running);
    assert!(alive(at.core_pid) && pids.iter().all(|pid| alive(*pid)));

    world.control("exit=198.51.100.7");
    assert!(
        wait(|| manager.state().status == Status::Failed),
        "没有发现出口变化"
    );
    let state = manager.state();
    assert!(state.error.unwrap().contains("198.51.100.7"));
    assert!(state.endpoint.is_none() && state.exit_ip.is_none());
    assert!(wait(|| !pids.iter().any(|pid| alive(*pid))));
    assert_eq!(cores(), NONE);
}

/// 内核仍在运行，但它的监听端口和本次记录不再一致
#[test]
fn runtime_port_change_stops_profile() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let at = activate(&manager, &world.profile("A"), &[world.app("app")]);
    let pids = world.app_dumps("app").map(|dump| pid(&dump));
    // 选好的端口可能被并行的测试抢先占用，此时内核也返回 204 但没有监听，要换一个再试
    let changed = (0..5).any(|_| {
        let extra = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let (code, _) = curl(&[
            "--noproxy",
            "*",
            "-X",
            "PATCH",
            "-H",
            &format!("Authorization: Bearer {}", world.secret()),
            "-d",
            &format!("{{\"mixed-port\":{extra}}}"),
            &format!("http://127.0.0.1:{}/configs", at.controller_port),
        ]);
        assert_eq!(code, "204");
        // 发现变化后内核很快会被停掉，所以监听和停止都算改动已生效
        let suffix = format!(":{extra}");
        listeners()
            .iter()
            .any(|(address, pid)| *pid == at.core_pid && address.ends_with(&suffix))
            || !alive(at.core_pid)
    });
    assert!(changed, "内核没有监听新端口");
    assert!(
        wait(|| manager.state().status == Status::Failed),
        "没有发现端口变化"
    );
    assert!(manager.state().error.unwrap().contains("端口的归属"));
    assert!(wait(|| !pids.iter().any(|pid| alive(*pid))));
    assert_eq!(cores(), NONE);
}

#[test]
fn switch_cleans_old_profile() {
    let world = World::new();
    let manager = Manager::new(world.settings.clone());
    let old = activate(&manager, &world.profile("A"), &[world.app("app")]);
    let old_secret = world.secret();
    let pids = world.app_dumps("app").map(|dump| pid(&dump));
    let mut long = Command::new("curl.exe")
        .args([
            "-s",
            "-N",
            "--noproxy",
            "",
            "-x",
            &format!("http://127.0.0.1:{}", old.proxy_port),
            "http://long.test/slow",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut first = [0; 1];
    long.stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut first)
        .unwrap();

    // 切档期间持续观察：新内核出现时，旧内核、旧应用和旧端口必须已经消失
    let done = Arc::new(AtomicBool::new(false));
    let flag = done.clone();
    let watcher = thread::spawn(move || {
        let mut overlap = vec![];
        while !flag.load(Ordering::SeqCst) {
            let now = cores();
            if now.iter().any(|pid| *pid != old.core_pid) {
                overlap.extend(now.into_iter().filter(|pid| *pid == old.core_pid));
                overlap.extend(pids.into_iter().filter(|pid| alive(*pid)));
                let ports =
                    [old.proxy_port, old.controller_port].map(|port| format!("127.0.0.1:{port}"));
                overlap.extend(
                    listeners()
                        .into_iter()
                        .filter(|x| ports.contains(&x.0))
                        .map(|x| x.1),
                );
            }
        }
        overlap
    });
    let new = activate(&manager, &world.profile("B"), &[]);
    done.store(true, Ordering::SeqCst);
    assert_eq!(watcher.join().unwrap(), NONE, "新旧档案同时存在");

    assert!(
        wait(|| long.try_wait().unwrap().is_some()),
        "旧连接没有断开"
    );
    let ports = [new.proxy_port, new.controller_port];
    assert!(!ports.contains(&old.proxy_port) && !ports.contains(&old.controller_port));
    assert_ne!(world.secret(), old_secret);
    assert_eq!(
        controller(new.controller_port, "/version", Some(&old_secret)).0,
        "401"
    );
    assert_eq!(manager.state().profile.as_deref(), Some("B"));
}

#[test]
fn switch_stops_if_cleanup_fails() {
    let world = World::new();
    let manager = Manager::with_stopper(world.settings.clone(), Box::new(|| vec![4321]));
    activate(&manager, &world.profile("A"), &[world.app("app")]);
    let error = manager
        .activate(&world.profile("B"), &[world.app("second")])
        .unwrap_err();
    assert_eq!(error, Error::Leftover(vec![4321]));
    let state = manager.state();
    assert_eq!(state.status, Status::Failed);
    assert!(state.error.unwrap().contains("4321"));
    assert_ne!(state.profile.as_deref(), Some("B"));
    assert!(!world.dir.join("second.json").exists());
    assert_eq!(cores(), NONE, "旧线路应保持阻断");
}

#[test]
fn node_change_rebuilds_core() {
    let (first, second) = (World::new(), World::new());
    second.control("exit=198.51.100.7");
    let manager = Manager::new(first.settings.clone());
    let mut profile = first.profile("A");
    let old = activate(&manager, &profile, &[first.app("app")]);
    let pids = first.app_dumps("app").map(|dump| pid(&dump));
    assert!(
        manager
            .state()
            .checks
            .iter()
            .any(|check| check.value.contains(EXIT))
    );

    profile.chain = second.profile("A").chain;
    profile.exit_ip = None;
    let new = activate(&manager, &profile, &[]);
    assert_ne!(new.core_pid, old.core_pid);
    assert!(wait(
        || !alive(old.core_pid) && !pids.iter().any(|pid| alive(*pid))
    ));
    let state = manager.state();
    assert_eq!(state.exit_ip, Some("198.51.100.7".parse().unwrap()));
    assert!(
        !serde_json::to_string(&state).unwrap().contains(EXIT),
        "仍显示旧出口"
    );
    assert!(second.saw("socks", "exit.test:443"));
}
