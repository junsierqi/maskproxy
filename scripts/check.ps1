param([switch]$Browser, [switch]$DeviceHardware, [switch]$DeviceAdapterHardware, [string]$Python)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
function Invoke-Check {
  param([string]$Program, [string[]]$Arguments)
  & $Program @Arguments
  if ($LASTEXITCODE -ne 0) { throw "Check failed: $Program $Arguments" }
}
if (-not $Python) { $Python = Join-Path (Get-Location) 'build/manager-venv/Scripts/python.exe' }
if (-not (Test-Path -LiteralPath $Python)) { throw 'Create build/manager-venv and install manager/requirements-dev.txt first.' }
Invoke-Check -Program $Python -Arguments @('scripts/check_entry_test.py')
$formatter = Get-Command clang-format.exe -ErrorAction SilentlyContinue
if ($formatter) { $formatterPath = $formatter.Source }
else {
  $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
  $formatterPath = if (Test-Path -LiteralPath $vswhere) {
    & $vswhere -latest -products '*' -find 'VC\Tools\Llvm\bin\clang-format.exe' | Select-Object -First 1
  }
  if (-not $formatterPath -or -not (Test-Path -LiteralPath $formatterPath)) { throw 'Install clang-format 19 and add its executable to PATH.' }
}
$sourceFiles = Get-ChildItem backend -Recurse -File | Where-Object { $_.Extension -in '.cpp', '.hpp' } | ForEach-Object { $_.FullName }
Invoke-Check -Program $formatterPath -Arguments (@('--dry-run', '--Werror') + $sourceFiles)
Invoke-Check -Program cmake -Arguments @('--preset', 'windows')
Invoke-Check -Program cmake -Arguments @('--build', '--preset', 'windows', '--parallel', '4')
Invoke-Check -Program ctest -Arguments @('--preset', 'windows')
Invoke-Check -Program $Python -Arguments @('-m', 'ruff', 'check', 'manager')
Invoke-Check -Program $Python -Arguments @('-m', 'ruff', 'format', '--check', 'manager')
Invoke-Check -Program $Python -Arguments @('-m', 'ruff', 'check', '--config', 'manager/pyproject.toml', 'nodes', 'clients/desktop', 'scripts/configure_nodes.py', 'scripts/configure_nodes_test.py', 'scripts/build_desktop.py', 'scripts/build_desktop_test.py', 'scripts/check_entry_test.py', 'scripts/validate_contract.py', 'tests/accounting_test.py', 'tests/openvpn_client_fixture.py', 'tests/traffic_probe.py', 'tests/test_traffic_probe.py', 'tests/desktop_dns_sandbox.py', 'tests/test_desktop_dns_sandbox.py', 'tests/desktop_routed_vpn_test.py', 'tests/test_desktop_routed_vpn.py', 'tests/desktop_parent_isolation.py', 'tests/test_desktop_parent_isolation.py', 'tests/desktop_installed_client.py', 'tests/test_desktop_installed_client.py', 'tests/desktop_crash_test.py', 'tests/test_desktop_crash.py', 'tests/desktop_resolved_sandbox.py', 'tests/test_desktop_resolved_sandbox.py', 'tests/desktop_resolved_native.py', 'tests/desktop_resolved_native_test.py', 'tests/desktop_physical_client_isolation.py', 'tests/test_desktop_physical_client_isolation.py', 'tests/desktop_physical_bridge.py', 'tests/desktop_windows_network.py', 'tests/test_desktop_windows_network.py', 'tests/desktop_physical_server.py', 'tests/test_desktop_physical_bridge.py')
Invoke-Check -Program $Python -Arguments @('-m', 'ruff', 'format', '--check', '--config', 'manager/pyproject.toml', 'nodes', 'clients/desktop', 'scripts/configure_nodes.py', 'scripts/configure_nodes_test.py', 'scripts/build_desktop.py', 'scripts/build_desktop_test.py', 'scripts/check_entry_test.py', 'scripts/validate_contract.py', 'tests/accounting_test.py', 'tests/openvpn_client_fixture.py', 'tests/traffic_probe.py', 'tests/test_traffic_probe.py', 'tests/desktop_dns_sandbox.py', 'tests/test_desktop_dns_sandbox.py', 'tests/desktop_routed_vpn_test.py', 'tests/test_desktop_routed_vpn.py', 'tests/desktop_parent_isolation.py', 'tests/test_desktop_parent_isolation.py', 'tests/desktop_installed_client.py', 'tests/test_desktop_installed_client.py', 'tests/desktop_crash_test.py', 'tests/test_desktop_crash.py', 'tests/desktop_resolved_sandbox.py', 'tests/test_desktop_resolved_sandbox.py', 'tests/desktop_resolved_native.py', 'tests/desktop_resolved_native_test.py', 'tests/desktop_physical_client_isolation.py', 'tests/test_desktop_physical_client_isolation.py', 'tests/desktop_physical_bridge.py', 'tests/desktop_windows_network.py', 'tests/test_desktop_windows_network.py', 'tests/desktop_physical_server.py', 'tests/test_desktop_physical_bridge.py')
Invoke-Check -Program $Python -Arguments @('scripts/configure_nodes_test.py')
Invoke-Check -Program $Python -Arguments @('scripts/build_desktop_test.py')
Invoke-Check -Program $Python -Arguments @('nodes/test_http.py')
Invoke-Check -Program $Python -Arguments @('nodes/openvpn/test_sync.py')
Invoke-Check -Program $Python -Arguments @('nodes/openvpn/test_control.py')
Invoke-Check -Program $Python -Arguments @('nodes/openvpn/test_lifecycle.py')
Invoke-Check -Program $Python -Arguments @('tests/test_traffic_probe.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_profiles.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_transport.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_authorization.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_state.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_session_journal.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_controller.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_controller_gate.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_ticket_buffer.py')
Invoke-Check -Program $Python -Arguments @('tests/test_desktop_dns_sandbox.py')
Invoke-Check -Program $Python -Arguments @('tests/test_desktop_routed_vpn.py')
Invoke-Check -Program $Python -Arguments @('tests/test_desktop_parent_isolation.py')
Invoke-Check -Program $Python -Arguments @('tests/test_desktop_installed_client.py')
Invoke-Check -Program $Python -Arguments @('tests/test_desktop_crash.py')
Invoke-Check -Program $Python -Arguments @('tests/test_desktop_resolved_sandbox.py')
Invoke-Check -Program $Python -Arguments @('tests/desktop_resolved_native_test.py')
Invoke-Check -Program $Python -Arguments @('tests/test_desktop_physical_client_isolation.py')
Invoke-Check -Program $Python -Arguments @('tests/test_desktop_windows_network.py')
Invoke-Check -Program $Python -Arguments @('tests/test_desktop_physical_bridge.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_adapter.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_vpn_process.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_vpn_management.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_vpn_runtime.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_dns_helper.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_dns_service_helper.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_resolved_contract.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_resolved_observer.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_network_state.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_dns_observer.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_network_state.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_network_messages.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_message_pipe.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_json_contract.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_dpapi.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_security_resources.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_ip_interface.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_ip_route.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_ip_address.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_udp_transport.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_udp_relay.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_wfp_session.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_read_pipe.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_wfp_worker.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_wfp_capsule.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_wfp_runtime.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_wfp_supervisor.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_wfp_sublayer.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_wfp_udp_intent.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_wfp_udp_projection.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_runtime_stage.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_udp_filter_journal.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_wfp_journal.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_wfp_writer.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_wfp_durable_capsule.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_wfp_durable_worker.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_wfp_durable_supervisor.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_core_startup.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_network_operations.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_service_transcript.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_interface_ids.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_driver_package.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_runtime_pin_owner.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_driver_stage_journal.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_driver_selection.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_driver_stage_ownership.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_tap_provision_journal.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_tap_status.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_tap_provision.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_driver_stage.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_network_journal.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_session_lock.py')
Invoke-Check -Program $Python -Arguments @('clients/desktop/test_keys.py')
if ($DeviceHardware) {
  Invoke-Check -Program $Python -Arguments @('clients/desktop/test_keys.py', '--hardware')
  Invoke-Check -Program $Python -Arguments @('clients/desktop/test_controller.py', '--hardware', 'ManagerControllerTests.test_actual_cli_protected_init_open_enroll_and_optional_approved_hold')
  Invoke-Check -Program $Python -Arguments @('clients/desktop/test_authorization.py', '--hardware', 'ManagerTests.test_actual_protected_signer_with_real_manager_protocol')
}
if ($DeviceAdapterHardware) {
  Invoke-Check -Program $Python -Arguments @('clients/desktop/test_windows_adapter.py', '--hardware')
}
Invoke-Check -Program $Python -Arguments @('tests/accounting_test.py')
Invoke-Check -Program $Python -Arguments @('manager/manage.py', 'check')
Invoke-Check -Program $Python -Arguments @('manager/manage.py', 'makemigrations', '--check', '--dry-run')
Invoke-Check -Program $Python -Arguments @('manager/manage.py', 'test', 'control.tests', '--verbosity', '1')
Invoke-Check -Program $Python -Arguments @('scripts/validate_contract.py')
foreach ($task in @('typecheck', 'lint', 'format:check', 'build')) {
  Invoke-Check -Program npm.cmd -Arguments @('--prefix', 'web', 'run', $task)
}
if ($Browser) { Invoke-Check -Program npm.cmd -Arguments @('--prefix', 'web', 'run', 'test:e2e') }
