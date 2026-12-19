pub mod app;
mod badge;
pub mod network;
pub mod proxies;
mod tray;

#[cfg(feature = "desktop-e2e")]
#[path = "../tests/e2e/fixture.rs"]
mod fixture;

use std::sync::Arc;

use tauri::Manager as _;

pub fn run() {
    if !tray::single_instance() {
        return;
    }
    #[cfg_attr(not(feature = "desktop-e2e"), allow(unused_mut))]
    let mut context = tauri::generate_context!();
    #[cfg(feature = "desktop-e2e")]
    fixture::keep_aside(context.config_mut());
    let application = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let core = app::Core::new(app.handle()).map_err(Box::<dyn std::error::Error>::from)?;
            app.manage(core.clone());
            tray::setup(app)?;
            #[cfg(feature = "desktop-e2e")]
            fixture::show_aside(app)?;
            // 启动内核和核对出口要几秒，不能挡住窗口
            let scheduler = core.clone();
            std::thread::spawn(move || core.resume());
            scheduler.schedule();
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            app::snapshot,
            app::activate,
            app::create_profile,
            app::rename_profile,
            app::delete_profile,
            app::set_line,
            app::refresh_subscription,
            app::recheck,
            app::launch_app,
            app::set_shell,
            app::pick_program,
            app::import_proxies,
            app::pick_file,
            app::save_proxy,
            app::delete_proxy,
            app::update_proxy,
            app::test_proxy,
            app::quit,
            app::set_confirm_quit,
        ])
        .build(context)
        .expect("启动 Tauri 应用失败");
    application.run(|handle, event| {
        if let tauri::RunEvent::Exit = event {
            handle.state::<Arc<app::Core>>().shutdown();
        }
    });
}
