#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
manager_python="${MASKPROXY_MANAGER_PYTHON:-build/manager-venv/bin/python}"
if [ ! -x "$manager_python" ]; then
  echo 'Create build/manager-venv and install manager/requirements-dev.txt first.' >&2
  exit 1
fi
"$manager_python" scripts/check_entry_test.py
find backend -type f \( -name '*.cpp' -o -name '*.hpp' \) -exec clang-format --dry-run --Werror {} +
cmake --preset linux
cmake --build --preset linux --parallel 4
ctest --preset linux
"$manager_python" -m ruff check manager
"$manager_python" -m ruff format --check manager
"$manager_python" -m ruff check --config manager/pyproject.toml nodes clients/desktop scripts/configure_nodes.py scripts/configure_nodes_test.py scripts/build_desktop.py scripts/build_desktop_test.py scripts/check_entry_test.py scripts/validate_contract.py tests/accounting_test.py tests/openvpn_client_fixture.py tests/traffic_probe.py tests/test_traffic_probe.py tests/desktop_dns_sandbox.py tests/test_desktop_dns_sandbox.py tests/desktop_routed_vpn_test.py tests/test_desktop_routed_vpn.py tests/desktop_parent_isolation.py tests/test_desktop_parent_isolation.py tests/desktop_installed_client.py tests/test_desktop_installed_client.py tests/desktop_crash_test.py tests/test_desktop_crash.py tests/desktop_resolved_sandbox.py tests/test_desktop_resolved_sandbox.py tests/desktop_resolved_native.py tests/desktop_resolved_native_test.py tests/desktop_physical_client_isolation.py tests/test_desktop_physical_client_isolation.py tests/desktop_physical_bridge.py tests/desktop_windows_network.py tests/test_desktop_windows_network.py tests/desktop_physical_server.py tests/test_desktop_physical_bridge.py
"$manager_python" -m ruff format --check --config manager/pyproject.toml nodes clients/desktop scripts/configure_nodes.py scripts/configure_nodes_test.py scripts/build_desktop.py scripts/build_desktop_test.py scripts/check_entry_test.py scripts/validate_contract.py tests/accounting_test.py tests/openvpn_client_fixture.py tests/traffic_probe.py tests/test_traffic_probe.py tests/desktop_dns_sandbox.py tests/test_desktop_dns_sandbox.py tests/desktop_routed_vpn_test.py tests/test_desktop_routed_vpn.py tests/desktop_parent_isolation.py tests/test_desktop_parent_isolation.py tests/desktop_installed_client.py tests/test_desktop_installed_client.py tests/desktop_crash_test.py tests/test_desktop_crash.py tests/desktop_resolved_sandbox.py tests/test_desktop_resolved_sandbox.py tests/desktop_resolved_native.py tests/desktop_resolved_native_test.py tests/desktop_physical_client_isolation.py tests/test_desktop_physical_client_isolation.py tests/desktop_physical_bridge.py tests/desktop_windows_network.py tests/test_desktop_windows_network.py tests/desktop_physical_server.py tests/test_desktop_physical_bridge.py
"$manager_python" scripts/configure_nodes_test.py
"$manager_python" scripts/build_desktop_test.py
"$manager_python" nodes/test_http.py
"$manager_python" nodes/openvpn/test_sync.py
"$manager_python" nodes/openvpn/test_control.py
"$manager_python" nodes/openvpn/test_lifecycle.py
"$manager_python" tests/test_traffic_probe.py
"$manager_python" clients/desktop/test_profiles.py
"$manager_python" clients/desktop/test_transport.py
"$manager_python" clients/desktop/test_authorization.py
"$manager_python" clients/desktop/test_state.py
"$manager_python" clients/desktop/test_session_journal.py
"$manager_python" clients/desktop/test_controller.py
"$manager_python" clients/desktop/test_windows_controller_gate.py
"$manager_python" clients/desktop/test_ticket_buffer.py
"$manager_python" tests/test_desktop_dns_sandbox.py
"$manager_python" tests/test_desktop_routed_vpn.py
"$manager_python" tests/test_desktop_parent_isolation.py
"$manager_python" tests/test_desktop_installed_client.py
"$manager_python" tests/test_desktop_crash.py
"$manager_python" tests/test_desktop_resolved_sandbox.py
"$manager_python" tests/desktop_resolved_native_test.py
"$manager_python" tests/test_desktop_physical_client_isolation.py
"$manager_python" tests/test_desktop_windows_network.py
"$manager_python" tests/test_desktop_physical_bridge.py
"$manager_python" clients/desktop/test_windows_adapter.py
"$manager_python" clients/desktop/test_vpn_process.py
"$manager_python" clients/desktop/test_vpn_management.py
"$manager_python" clients/desktop/test_vpn_runtime.py
"$manager_python" clients/desktop/test_dns_helper.py
"$manager_python" clients/desktop/test_dns_service_helper.py
"$manager_python" clients/desktop/test_resolved_contract.py
"$manager_python" clients/desktop/test_resolved_observer.py
"$manager_python" clients/desktop/test_network_state.py
"$manager_python" clients/desktop/test_windows_dns_observer.py
"$manager_python" clients/desktop/test_windows_network_state.py
"$manager_python" clients/desktop/test_windows_network_messages.py
"$manager_python" clients/desktop/test_windows_message_pipe.py
"$manager_python" clients/desktop/test_json_contract.py
"$manager_python" clients/desktop/test_dpapi.py
"$manager_python" clients/desktop/test_security_resources.py
"$manager_python" clients/desktop/test_windows_ip_interface.py
"$manager_python" clients/desktop/test_windows_ip_route.py
"$manager_python" clients/desktop/test_windows_ip_address.py
"$manager_python" clients/desktop/test_windows_udp_transport.py
"$manager_python" clients/desktop/test_windows_udp_relay.py
"$manager_python" clients/desktop/test_windows_wfp_session.py
"$manager_python" clients/desktop/test_windows_read_pipe.py
"$manager_python" clients/desktop/test_windows_wfp_worker.py
"$manager_python" clients/desktop/test_windows_wfp_capsule.py
"$manager_python" clients/desktop/test_windows_wfp_runtime.py
"$manager_python" clients/desktop/test_windows_wfp_supervisor.py
"$manager_python" clients/desktop/test_windows_wfp_sublayer.py
"$manager_python" clients/desktop/test_windows_wfp_udp_intent.py
"$manager_python" clients/desktop/test_windows_wfp_udp_projection.py
"$manager_python" clients/desktop/test_windows_runtime_stage.py
"$manager_python" clients/desktop/test_windows_udp_filter_journal.py
"$manager_python" clients/desktop/test_windows_wfp_udp_filter.py
"$manager_python" clients/desktop/test_windows_wfp_udp_writer.py
"$manager_python" clients/desktop/test_windows_wfp_udp_worker.py
"$manager_python" clients/desktop/test_windows_wfp_udp_capsule.py
"$manager_python" clients/desktop/test_windows_wfp_udp_query.py
"$manager_python" clients/desktop/test_windows_wfp_udp_query_worker.py
"$manager_python" clients/desktop/test_windows_wfp_udp_query_capsule.py
"$manager_python" clients/desktop/test_windows_wfp_app_id.py
"$manager_python" clients/desktop/test_windows_wfp_app_id_worker.py
"$manager_python" clients/desktop/test_windows_wfp_app_id_capsule.py
"$manager_python" clients/desktop/test_windows_wfp_udp_parent.py
"$manager_python" clients/desktop/test_windows_wfp_journal.py
"$manager_python" clients/desktop/test_windows_wfp_writer.py
"$manager_python" clients/desktop/test_windows_wfp_durable_capsule.py
"$manager_python" clients/desktop/test_windows_wfp_durable_worker.py
"$manager_python" clients/desktop/test_windows_wfp_durable_supervisor.py
"$manager_python" clients/desktop/test_core_startup.py
"$manager_python" clients/desktop/test_windows_network_operations.py
"$manager_python" clients/desktop/test_windows_service_transcript.py
"$manager_python" clients/desktop/test_windows_interface_ids.py
"$manager_python" clients/desktop/test_windows_driver_package.py
"$manager_python" clients/desktop/test_runtime_pin_owner.py
"$manager_python" clients/desktop/test_driver_stage_journal.py
"$manager_python" clients/desktop/test_windows_driver_selection.py
"$manager_python" clients/desktop/test_driver_stage_ownership.py
"$manager_python" clients/desktop/test_tap_provision_journal.py
"$manager_python" clients/desktop/test_tap_status.py
"$manager_python" clients/desktop/test_windows_tap_provision.py
"$manager_python" clients/desktop/test_windows_driver_stage.py
"$manager_python" clients/desktop/test_windows_network_journal.py
"$manager_python" clients/desktop/test_session_lock.py
"$manager_python" clients/desktop/test_keys.py
"$manager_python" tests/accounting_test.py
"$manager_python" manager/manage.py check
"$manager_python" manager/manage.py makemigrations --check --dry-run
"$manager_python" manager/manage.py test control.tests --verbosity 1
"$manager_python" scripts/validate_contract.py
for task in typecheck lint format:check build; do
  npm --prefix web run "$task"
done
for option in "$@"; do
  case "$option" in
    --browser) MASKPROXY_TEST_PYTHON="$manager_python" npm --prefix web run test:e2e ;;
    --network)
      "$manager_python" tests/proxy_test.py build/linux/backend/maskproxy-node
      "$manager_python" nodes/wireguard/test_firewall.py FirewallTests
      "$manager_python" tests/openvpn_test.py
      ;;
    --device-hardware)
      "$manager_python" clients/desktop/test_keys.py --hardware
      "$manager_python" clients/desktop/test_controller.py --hardware ManagerControllerTests.test_actual_cli_protected_init_open_enroll_and_optional_approved_hold
      "$manager_python" clients/desktop/test_authorization.py --hardware ManagerTests.test_actual_protected_signer_with_real_manager_protocol
      ;;
    --legacy-wireguard)
      "$manager_python" nodes/wireguard/test_firewall.py
      "$manager_python" tests/vpn_test.py
      ;;
    *) echo "Unknown check option: $option" >&2; exit 1 ;;
  esac
done
