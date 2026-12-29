// SPDX-License-Identifier: GPL-3.0-or-later
//! T114 — `dnetd install`, `dnetd uninstall` and `dnetd stop`: the service registers and removes itself,
//! so any installer (or a person, by hand) needs only to copy the files and call these.
//!
//! - **`install`** refuses unless the programs it would run as SYSTEM are out of reach of ordinary
//!   users (the same check the service makes before connecting) and the primary core sits beside it.
//!   It makes `%PROGRAMDATA%\DNet Engine` and its `run` and `state` directories private to SYSTEM and
//!   Administrators, refusing one someone else owns. It then registers (or, on an upgrade,
//!   re-registers) `DNetEngine` as an automatic LocalSystem service that waits for the network stack and
//!   is restarted by the SCM if it fails, and starts it.
//! - **`uninstall`** stops the service, which takes any tunnel down; restores anything a stop left
//!   (the same recovery the service runs at start); and only then deletes the service. Before either, it takes the
//!   kill-switch guard out of the firewall by its provider's key. If the network
//!   cannot be restored the service stays installed, so its next start can try again: nobody would
//!   restore it after the service is gone. The guard and the network are seen to even when the service
//!   is already gone. `--remove-settings` also deletes the saved settings and endpoint credentials.
//! - **`stop`** stops the service and waits, for an upgrade to replace the files.
//!
//! Each prints one line per step and exits non-zero on the first failure, for an installer's log.

/// What `dnetd` was asked to do from the command line, when it is not being started as the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admin {
    Install,
    Uninstall {
        remove_settings: bool,
    },
    Stop,
    /// Take the kill-switch guard out of the firewall, with the service stopped or running: the way out that needs
    /// nothing else to work.
    ReleaseGuard,
}

/// The administrative command in `args` (without the program name), `None` for an ordinary start (by
/// the SCM, or `--console`), or why the words are not a command.
#[cfg_attr(not(windows), allow(dead_code))] // Windows reads it at start; the tests run everywhere.
pub fn admin_command(args: &[String]) -> Option<Result<Admin, String>> {
    let (first, rest) = args.split_first()?;
    let command = match first.as_str() {
        "install" => Admin::Install,
        "uninstall" => Admin::Uninstall {
            remove_settings: false,
        },
        "stop" => Admin::Stop,
        "release-guard" => Admin::ReleaseGuard,
        _ => return None,
    };
    Some(match (command, rest) {
        (_, []) => Ok(command),
        (Admin::Uninstall { .. }, [flag]) if flag == "--remove-settings" => Ok(Admin::Uninstall {
            remove_settings: true,
        }),
        _ => Err(format!(
            "`dnetd {first}` takes no other words{}",
            if first == "uninstall" {
                " except --remove-settings"
            } else {
                ""
            }
        )),
    })
}

/// The service's security descriptor with one ACE added: the person signed in at this computer may START the service
/// (`RP`, SERVICE_START), and nothing else beyond what they already could (look at it). Starting is all a person needs to
/// bring DNet Engine back after quitting it completely (T214); stopping goes through the service's own control request, and
/// changing or deleting the service stays with administrators. A service that only starts what it was installed to start
/// gives no one anything by being started.
///
/// `None` when `sddl` is not a descriptor with a DACL this can add to (it is left alone, and the caller says so). The ACE
/// is added once: a descriptor that already holds it comes back unchanged.
#[cfg_attr(not(windows), allow(dead_code))] // Windows reads it at install; the tests run everywhere.
pub fn grant_start_to_interactive_users(sddl: &str) -> Option<String> {
    const ACE: &str = "(A;;RP;;;IU)";
    let sddl = sddl.trim();
    let dacl = sddl.find("D:")?;
    // The DACL ends where the SACL begins, or at the end. Only well-formed parenthesised ACEs may follow `D:`.
    let end = sddl[dacl..].find("S:").map_or(sddl.len(), |i| dacl + i);
    // Present in the DACL itself (an ACE of the same text in the audit list grants nothing).
    if sddl[dacl..end].contains(ACE) {
        return Some(sddl.to_owned());
    }
    let acl = &sddl[dacl + 2..end];
    let flags_end = acl.find('(').unwrap_or(acl.len());
    let (flags, aces) = acl.split_at(flags_end);
    if !flags.chars().all(|c| c.is_ascii_uppercase()) || !well_formed_aces(aces) {
        return None;
    }
    Some(format!("{}{}{}", &sddl[..end], ACE, &sddl[end..]))
}

/// `(...)(...)` and nothing else, with balanced, unnested parentheses.
fn well_formed_aces(text: &str) -> bool {
    let mut open = false;
    for c in text.chars() {
        match (c, open) {
            ('(', false) => open = true,
            (')', true) => open = false,
            ('(' | ')', _) => return false,
            (_, true) => {}
            (_, false) => return false,
        }
    }
    !open
}

/// What taking DNet Engine off this computer does to it, so the order can be tested without a computer.
#[cfg_attr(not(windows), allow(dead_code))] // Windows uninstalls; the tests run everywhere.
pub trait Removal {
    /// Stop the service, which takes any tunnel down.
    fn stop_service(&mut self) -> anyhow::Result<()>;
    /// Take the kill-switch guard out of the firewall.
    fn release_guard(&mut self) -> anyhow::Result<()>;
    /// Undo every network change still on record.
    fn restore_network(&mut self) -> anyhow::Result<()>;
    /// Unregister the service.
    fn delete_service(&mut self) -> anyhow::Result<()>;
}

/// Uninstall in order, stopping at the first failure, so the service is never removed from a computer whose network
/// it could not restore.
///
/// The guard belongs to the service and is tied to it: with the service gone nothing would ever take it out, and the
/// computer would have no network (ADR-0006 §5a condition 3). It comes out first and by the provider's key, whatever
/// the journal says and whether or not the recovery succeeds, so a stuck recovery can never strand it. Whatever a
/// stop could not undo (one that ran out of time, an earlier crash) is undone next, before the only thing that would
/// undo it is gone. Both happen even when the service is not registered (T247): what it left behind may still be
/// there, and the uninstall goes on to delete the program that can remove it.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn remove_service(steps: &mut dyn Removal, installed: bool) -> anyhow::Result<()> {
    if installed {
        steps.stop_service()?;
    }
    steps.release_guard()?;
    steps.restore_network()?;
    if installed {
        steps.delete_service()?;
    }
    Ok(())
}

#[cfg(windows)]
pub use windows_impl::run;

#[cfg(windows)]
mod windows_impl {
    use std::ffi::OsString;
    use std::path::Path;
    use std::time::{Duration, Instant};

    use anyhow::{anyhow, bail, Context};
    use dnet_config::persist::default_config_path;
    use dnet_config::write::{default_run_dir, prepare_private_dir};
    use windows_service::service::{
        Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceDependency,
        ServiceErrorControl, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo,
        ServiceStartType, ServiceState, ServiceType,
    };
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    use super::{remove_service, Admin, Removal};
    use crate::effects::{programs_of, Layout};
    use crate::svc::SERVICE_NAME;

    const DISPLAY_NAME: &str = "DNet Engine";
    const DESCRIPTION: &str =
        "Keeps this computer's connection working on restrictive and unreliable networks.";

    const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
    const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;

    /// How long a start may take to report Running.
    const START_WAIT: Duration = Duration::from_secs(30);

    pub fn run(command: Admin) -> anyhow::Result<()> {
        match command {
            Admin::Install => install(),
            Admin::Uninstall { remove_settings } => uninstall(remove_settings),
            Admin::ReleaseGuard => release_guard(),
            Admin::Stop => match open(ServiceAccess::QUERY_STATUS | ServiceAccess::STOP)? {
                Some(service) => stop_and_wait(&service),
                None => {
                    println!("the service is not installed; nothing to stop");
                    Ok(())
                }
            },
        }
    }

    /// The guard out of the firewall, by the provider's key, whatever else is or is not working. Removing what is not
    /// there is not an error.
    fn release_guard() -> anyhow::Result<()> {
        dnet_netstate::guard_engine::Engine::open()
            .and_then(|engine| engine.remove_all())
            .map_err(|error| anyhow!("the firewall guard could not be removed: {error}"))?;
        println!("firewall guard: removed");
        Ok(())
    }

    fn install() -> anyhow::Result<()> {
        let exe = std::env::current_exe().context("the service cannot find its own path")?;
        let layout = Layout::installed().context("the service cannot find its own directory")?;
        if !layout.primary_core.is_file() {
            bail!(
                "{} is missing; the package is incomplete",
                layout.primary_core.display()
            );
        }
        // A service runs as SYSTEM: registering one that an ordinary user could replace would hand
        // that user SYSTEM. The service refuses to connect from such a folder; refuse to install there.
        dnet_config::install_trust::verify_programs(&programs_of(&layout)).map_err(|problem| {
            anyhow!("refusing to install where ordinary users could change the programs ({problem}); install into a folder only administrators can change")
        })?;
        println!("installation folder: only administrators can change it");

        let run = default_run_dir();
        let base = run
            .parent()
            .ok_or_else(|| anyhow!("the data folder has no parent"))?
            .to_path_buf();
        let state = default_config_path()
            .parent()
            .ok_or_else(|| anyhow!("the settings folder has no parent"))?
            .to_path_buf();
        // The base first: its owner decides who could later rewrite what is inside it.
        for dir in [&base, &run, &state] {
            prepare_private_dir(dir).with_context(|| {
                format!(
                    "{} could not be made private to SYSTEM and Administrators",
                    dir.display()
                )
            })?;
        }
        println!(
            "data folder: {} (SYSTEM and Administrators only)",
            base.display()
        );

        let manager = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        )
        .context("the Service Control Manager refused; run this from an elevated prompt")?;
        let info = ServiceInfo {
            name: OsString::from(SERVICE_NAME),
            display_name: OsString::from(DISPLAY_NAME),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe,
            launch_arguments: vec![],
            // Start-up recovery restores routes and name servers through the network stack, so it
            // must be up first; a recovery that failed for want of it would keep the service from
            // connecting until the next restart.
            dependencies: vec![
                ServiceDependency::Service(OsString::from("Nsi")),
                ServiceDependency::Service(OsString::from("Tcpip")),
            ],
            account_name: None, // LocalSystem
            account_password: None,
        };
        let access = ServiceAccess::QUERY_STATUS
            | ServiceAccess::START
            | ServiceAccess::STOP
            | ServiceAccess::CHANGE_CONFIG;
        let service = match manager.open_service(SERVICE_NAME, access) {
            Ok(service) => {
                service
                    .change_config(&info)
                    .context("the existing service could not be updated")?;
                println!("service: updated");
                service
            }
            Err(error) if os_error(&error) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => {
                let service = manager
                    .create_service(&info, access)
                    .context("the service could not be registered")?;
                println!("service: registered");
                service
            }
            Err(error) => return Err(error).context("the service could not be opened"),
        };
        service.set_description(DESCRIPTION)?;
        // A crash restarts it (and its start-up recovery restores the network, then resumes the
        // connection the person left on); three failures in a day stop the retries.
        service.update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 60 * 60)),
            reboot_msg: None,
            command: None,
            actions: Some(
                [5, 30, 60]
                    .into_iter()
                    .map(|seconds| ServiceAction {
                        action_type: ServiceActionType::Restart,
                        delay: Duration::from_secs(seconds),
                    })
                    .collect(),
            ),
        })?;
        service.set_failure_actions_on_non_crash_failures(true)?;
        println!("service: restarts on failure (5 s, 30 s, 60 s)");
        match allow_the_signed_in_person_to_start_it() {
            Ok(()) => println!("service: the signed-in person may start it (and only start it)"),
            // Not fatal: without it the tray asks for administrator rights to start the service again.
            Err(error) => println!("service: the signed-in person may not start it ({error}); the tray will ask for administrator rights instead"),
        }

        if service.query_status()?.current_state != ServiceState::Running {
            service
                .start::<&str>(&[])
                .context("the service could not be started")?;
        }
        wait_for(&service, ServiceState::Running, START_WAIT)?;
        println!("service: running");
        Ok(())
    }

    /// `sc sdshow`, add the one ACE, `sc sdset`: through the system's own tool, so nothing here has to build a security
    /// descriptor by hand.
    fn allow_the_signed_in_person_to_start_it() -> anyhow::Result<()> {
        let shown = std::process::Command::new("sc.exe")
            .args(["sdshow", SERVICE_NAME])
            .output()
            .context("sc.exe could not be run")?;
        if !shown.status.success() {
            bail!("sc.exe sdshow failed");
        }
        let current = String::from_utf8_lossy(&shown.stdout).to_string();
        let updated = super::grant_start_to_interactive_users(&current).ok_or_else(|| {
            anyhow!("the service's security descriptor is not in a form that can be added to")
        })?;
        if updated == current.trim() {
            return Ok(());
        }
        let set = std::process::Command::new("sc.exe")
            .args(["sdset", SERVICE_NAME, &updated])
            .output()
            .context("sc.exe could not be run")?;
        if !set.status.success() {
            bail!("sc.exe sdset refused");
        }
        Ok(())
    }

    /// This computer, being uninstalled from.
    struct Machine {
        /// The registered service, or `None` when it is already gone.
        service: Option<Service>,
    }

    impl Removal for Machine {
        fn stop_service(&mut self) -> anyhow::Result<()> {
            match &self.service {
                Some(service) => stop_and_wait(service),
                None => Ok(()),
            }
        }

        fn release_guard(&mut self) -> anyhow::Result<()> {
            release_guard()
        }

        fn restore_network(&mut self) -> anyhow::Result<()> {
            let next = if self.service.is_some() {
                "the service is left installed so its next start can try again"
            } else {
                "restart this computer and uninstall again"
            };
            crate::recovery::recover_installation().map_err(|error| {
                anyhow!("the network changes could not all be restored ({error}); {next}")
            })?;
            println!("network: restored");
            Ok(())
        }

        fn delete_service(&mut self) -> anyhow::Result<()> {
            if let Some(service) = &self.service {
                service
                    .delete()
                    .context("the service could not be removed")?;
                println!("service: removed");
            }
            Ok(())
        }
    }

    fn uninstall(remove_settings: bool) -> anyhow::Result<()> {
        let service =
            open(ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE)?;
        let installed = service.is_some();
        if !installed {
            println!("service: not installed");
        }
        remove_service(&mut Machine { service }, installed)?;
        remove_firewall_rules();
        if remove_settings {
            remove_data_folder()?;
        }
        Ok(())
    }

    /// The transport program's own Windows Firewall rule (the tunnel library adds one named for the program's path the first
    /// time it runs) goes with the program. Said, not fatal: a rule that stays is harmless clutter, and this is the one thing
    /// an uninstall does that nothing depends on.
    fn remove_firewall_rules() {
        let layout = match Layout::installed() {
            Ok(layout) => layout,
            Err(_) => return,
        };
        match crate::effects::remove_transport_firewall_rule(&layout.primary_core) {
            crate::effects::TransportRule::Removed => {
                println!("firewall rules of the transport program: removed")
            }
            crate::effects::TransportRule::NoneThere => {
                println!("firewall rules of the transport program: none to remove")
            }
            crate::effects::TransportRule::Failed(kind) => {
                println!("firewall rules of the transport program: could not be removed ({kind})")
            }
        }
    }

    fn open(access: ServiceAccess) -> anyhow::Result<Option<Service>> {
        let manager =
            ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
                .context("the Service Control Manager refused; run this from an elevated prompt")?;
        match manager.open_service(SERVICE_NAME, access) {
            Ok(service) => Ok(Some(service)),
            Err(error) if os_error(&error) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => Ok(None),
            Err(error) => Err(error).context("the service could not be opened"),
        }
    }

    /// Stop the service and wait until it has: it takes the tunnel down first, which may take up to
    /// the service's own shutdown allowance.
    fn stop_and_wait(service: &Service) -> anyhow::Result<()> {
        if service.query_status()?.current_state == ServiceState::Stopped {
            println!("service: already stopped");
            return Ok(());
        }
        match service.stop() {
            Ok(_) => {}
            Err(error) if os_error(&error) == Some(ERROR_SERVICE_NOT_ACTIVE) => {}
            Err(error) => return Err(error).context("the service could not be stopped"),
        }
        wait_for(
            service,
            ServiceState::Stopped,
            crate::SHUTDOWN_WAIT + Duration::from_secs(30),
        )?;
        println!("service: stopped");
        Ok(())
    }

    fn wait_for(service: &Service, want: ServiceState, limit: Duration) -> anyhow::Result<()> {
        let started = Instant::now();
        loop {
            let state = service.query_status()?.current_state;
            if state == want {
                return Ok(());
            }
            if started.elapsed() > limit {
                bail!(
                    "the service did not reach {want:?} within {} s (it is {state:?})",
                    limit.as_secs()
                );
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    /// Delete `%PROGRAMDATA%\DNet Engine`, only if it is a real directory owned by SYSTEM or
    /// Administrators. Never through a link: removal by an administrator must not be steerable by
    /// whoever could have planted one.
    fn remove_data_folder() -> anyhow::Result<()> {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

        let run = default_run_dir();
        let Some(base) = run.parent() else {
            bail!("the data folder has no parent");
        };
        let meta = match std::fs::symlink_metadata(base) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                println!("settings: none to remove");
                return Ok(());
            }
            Err(error) => return Err(error).context("the data folder could not be examined"),
        };
        if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            bail!("{} is not a plain folder; left as it is", base.display());
        }
        if !owned_by_system_or_administrators(base)? {
            bail!(
                "{} is not owned by SYSTEM or Administrators; left as it is",
                base.display()
            );
        }
        std::fs::remove_dir_all(base)
            .with_context(|| format!("{} could not be removed", base.display()))?;
        println!("settings: removed {}", base.display());
        Ok(())
    }

    fn owned_by_system_or_administrators(dir: &Path) -> anyhow::Result<bool> {
        let sddl = dnet_config::write::win::read_owner_and_dacl_sddl(dir)?;
        Ok(sddl.starts_with("O:SY") || sddl.starts_with("O:BA"))
    }

    fn os_error(error: &windows_service::Error) -> Option<i32> {
        match error {
            windows_service::Error::Winapi(io) => io.raw_os_error(),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(words: &[&str]) -> Option<Result<Admin, String>> {
        admin_command(&words.iter().map(|w| w.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn the_three_commands_are_recognised() {
        assert_eq!(parse(&["install"]), Some(Ok(Admin::Install)));
        assert_eq!(parse(&["stop"]), Some(Ok(Admin::Stop)));
        assert_eq!(
            parse(&["uninstall"]),
            Some(Ok(Admin::Uninstall {
                remove_settings: false
            }))
        );
        assert_eq!(
            parse(&["uninstall", "--remove-settings"]),
            Some(Ok(Admin::Uninstall {
                remove_settings: true
            }))
        );
    }

    /// The way out that needs no running service and no console session: an administrator at a prompt takes the
    /// kill-switch guard out by its provider's key (T161, ADR-0006 §5a condition 3).
    #[test]
    fn release_guard_is_a_command_and_takes_no_other_words() {
        assert_eq!(parse(&["release-guard"]), Some(Ok(Admin::ReleaseGuard)));
        for bad in [&["release-guard", "now"][..], &["release-guard", "--all"]] {
            match parse(bad) {
                Some(Err(why)) => assert!(why.contains("release-guard"), "{why}"),
                other => panic!("{bad:?}: {other:?}"),
            }
        }
    }

    /// The SCM starts the service with no words; development runs use flags. Neither is a command.
    #[test]
    fn an_ordinary_start_is_not_a_command() {
        assert_eq!(parse(&[]), None);
        assert_eq!(parse(&["--console"]), None);
        assert_eq!(
            parse(&["--console", "--allow-untrusted-install", "install"]),
            None
        );
    }

    /// A word too many is refused rather than ignored: `install --remove-settings` must not install.
    #[test]
    fn extra_words_are_refused() {
        for words in [
            &["install", "--remove-settings"][..],
            &["install", "now"],
            &["stop", "--force"],
            &["uninstall", "--remove-setting"],
            &["uninstall", "--remove-settings", "--remove-settings"],
        ] {
            assert!(matches!(parse(words), Some(Err(_))), "{words:?}");
        }
    }

    #[test]
    fn interactive_users_may_start_the_service_and_nothing_else_is_added() {
        let default = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)";
        let updated = grant_start_to_interactive_users(default).unwrap();
        // The new ACE sits at the end of the DACL, before the SACL, and everything else is as it was.
        assert_eq!(
            updated,
            "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)(A;;RP;;;IU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)"
        );
        // Once: a second run does not add a second ACE.
        assert_eq!(grant_start_to_interactive_users(&updated).unwrap(), updated);
        // A descriptor with no SACL, and the system tool's trailing newline.
        assert_eq!(
            grant_start_to_interactive_users("D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)\r\n").unwrap(),
            "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;RP;;;IU)"
        );
    }

    #[test]
    fn an_owner_and_group_prefix_and_acl_flags_are_kept() {
        let with_owner = "O:SYG:SYD:PAI(A;;CCLCSWRPWPDTLOCRRC;;;SY)S:(AU;FA;CC;;;WD)";
        assert_eq!(
            grant_start_to_interactive_users(with_owner).unwrap(),
            "O:SYG:SYD:PAI(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;RP;;;IU)S:(AU;FA;CC;;;WD)"
        );
    }

    #[test]
    fn an_ace_of_the_same_text_in_the_audit_list_is_not_taken_for_the_grant() {
        let audit_only = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)S:(A;;RP;;;IU)";
        let updated = grant_start_to_interactive_users(audit_only).unwrap();
        assert_eq!(
            updated,
            "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;RP;;;IU)S:(A;;RP;;;IU)"
        );
    }

    /// What was done, in order, and which step is to fail.
    #[derive(Default)]
    struct Steps {
        done: Vec<&'static str>,
        fails: Option<&'static str>,
    }

    impl Steps {
        fn step(&mut self, name: &'static str) -> anyhow::Result<()> {
            self.done.push(name);
            match self.fails {
                Some(failing) if failing == name => Err(anyhow::anyhow!("{name} failed")),
                _ => Ok(()),
            }
        }
    }

    impl Removal for Steps {
        fn stop_service(&mut self) -> anyhow::Result<()> {
            self.step("stop")
        }
        fn release_guard(&mut self) -> anyhow::Result<()> {
            self.step("guard")
        }
        fn restore_network(&mut self) -> anyhow::Result<()> {
            self.step("restore")
        }
        fn delete_service(&mut self) -> anyhow::Result<()> {
            self.step("delete")
        }
    }

    #[test]
    fn an_uninstall_stops_frees_the_network_and_only_then_removes_the_service() {
        let mut steps = Steps::default();
        remove_service(&mut steps, true).unwrap();
        assert_eq!(steps.done, ["stop", "guard", "restore", "delete"]);
    }

    /// T247: a service somebody already removed may have left the guard and its network changes behind, and the
    /// uninstall goes on to delete the only program that can undo them.
    #[test]
    fn an_uninstall_frees_the_network_even_when_the_service_is_already_gone() {
        let mut steps = Steps::default();
        remove_service(&mut steps, false).unwrap();
        assert_eq!(steps.done, ["guard", "restore"]);
    }

    #[test]
    fn a_step_that_fails_stops_the_uninstall_with_or_without_the_service() {
        for (installed, fails, done) in [
            (true, "stop", &["stop"][..]),
            (true, "guard", &["stop", "guard"]),
            (true, "restore", &["stop", "guard", "restore"]),
            (false, "guard", &["guard"]),
            (false, "restore", &["guard", "restore"]),
        ] {
            let mut steps = Steps {
                fails: Some(fails),
                ..Steps::default()
            };
            assert!(
                remove_service(&mut steps, installed).is_err(),
                "{installed} {fails}"
            );
            assert_eq!(steps.done, done, "{installed} {fails}");
        }
    }

    #[test]
    fn a_descriptor_this_cannot_add_to_is_left_alone() {
        for bad in [
            "",
            "garbage",
            "O:BAG:SYS:(AU;FA;CC;;;WD)",
            "D:(A;;CC;;;SY",
            "D:(A;;CC;;;SY))(",
            "D:(A;;CC;;;(SY))",
            "D:xx(A;;CC;;;SY)",
            "D:(A;;CC;;;SY)junk",
        ] {
            assert_eq!(grant_start_to_interactive_users(bad), None, "{bad:?}");
        }
    }
}
