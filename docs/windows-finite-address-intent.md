# Inactive finite IPv4 candidate — TASK167 / REQ167

`FiniteIpv4Address` in `maskproxy_device.windows_finite_address` is pure input
data. It is not connected to the controller, a worker, a durable journal or any
native address API. Existing SDK78/dev18 installed artifacts and their README
remain frozen; working source adds one staged module (SDK79), not a new installed
distribution. All previously accepted95 source files remain unchanged.

The candidate accepts existing validated `InterfaceIds`, canonical unicast IPv4
text and positive exact integer lifetimes, valid at most60seconds and preferred
at mostvalid. It rejects zero-network, loopback, link-local, multicast, reserved,
IPv6 and noncanonical addresses. `/32`, manual origins1/1 and SkipAsSourceTRUE
are fixed. Prefix/address selection here does not establish tunnel reachability,
usable DAD state, address ownership or the safety of future host execution.

`value()` returns detached dictionaries. `intent` is at most1024bytes of sorted,
compact ASCII JSON. `from_intent()` requires exact bytes, exact schema/constants
and byte-for-byte canonical re-encoding. Unknown/missing/duplicate fields,
numeric aliases, alternate encodings and oversized values refuse with a fixed
public error. Exact data replay supplies no permission to replay an OS operation.
No timestamp, scope, DAD state, arbitrary action or ownership flag is accepted.

The module uses only pure existing interface/JSON validation. It does not load
a DLL, inspect an interface, open a file, launch a process or acquire a resource.
The [actual same-key experiment](windows-address-foreign-guest.md) established
complete row equality after Delete/1168/Create; row equality cannot supply the
missing native compare-and-swap or generation authority.

## Independent constructor-only verification

The [initializer contract](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-initializeunicastipaddressentry)
is VOID and changes caller-provided memory. Its default lifetimes are infinite,
origins unchanged and prefix illegal; they are not suitable finite inputs without
explicit overrides. This is an API default, not a product defect. The
[Create contract](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-createunicastipaddressentry)
requires successful DAD before usability; optimistic preferred-DAD is a distinct
Windows10 option. This candidate supplies no preferred-DAD shortcut. Its pure
serialization does not claim to initialize a native structure.

The QA-only projection and independently compiled SDK C oracle call only
InitializeUnicastIpAddressEntry into zeroed owned80byte buffers, then populate
a fixed synthetic LUID0x1122334455667788/index0 and documentation address
192.0.2.17, valid60/preferred50/manual1+1/prefix32/skipTRUE. DadState, ScopeId
and CreationTimeStamp retain initializer zero. The synthetic row is never
submitted to a table API. Every offset/field width, complete defaults and finite
80bytes are checked against independent byte/offset goldens. Compiler/linker,
SDK headers/import library, compiled imports and source hashes are checked.
No Get/Create/Set/Delete/Flush/compartment/interface query API is permitted.

Ten pure candidate tests pass. Affected strict JSON8 and interface32 models pass;
address observer13 models pass with3 opt-in native address queries explicitly
skipped. Those skips are not native validation. Three actual local initializer/
memory/source models and independent C compilation/byte comparison pass.
Original staged files and frozen/current lineage are recorded separately.

Final audit `task167-address-intent-audit.json` records exclusive stage
`task167-address-init-uwms3aq3`. C source SHA256
`ef77503ed36dd7598bf9139d60a5590c5ad7689fa8cf392a6dd4c5ee082814d1`,
executed coordinator SHA256
`f65b6f4b402dbd34d8b3e21aaa1d8f6d85de12523a4e52e3e47b3388ddefc971`;
141824byte EXE SHA256
`788a9eaf9a4b0330da773413c0d31da7d5c8f564ce172a7770712daf91f64e58`.
The complete native initializer and finite80byte values match independent
goldens, SHA256 respectively
`c83e6592640baf9db9a876f03f0ebf46cc49dc37b19d170bd6e69bb2f3d7aed7`
and `f612729bbef6b68b7a6bc4635f17f902069602b533c5c9425a01523123cf5925`.
The original bounded5second child exits0; its output is bounded16384bytes and
the executable cap262144bytes is checked before execution. Strict staticCRT/
W4/WX build and imported initializer-only checks pass. The earlier successful
constructor audit/source remains in `task167-preliminary-audit`; review added
the explicit planned executable cap before fresh final acceptance, without
changing the SDK contract or native effects.

Staged module SHA256
`80eb01515107c9003f9071cf363f39320eac821216a5c2b6a8e78d8c7c02e9d8`,
test SHA256
`72fefe63e387bfef87526bb7739649b414a8aa694fca0456a3b31e3ce93ef170`;
the audit separately records these additions and the exact staged79 inputs.
Old95 accepted source files/frozen80/package archives remain unchanged. No
new version, archive, installation or remote test context was created.

```powershell
python clients/desktop/test_windows_finite_address.py
python .idea-to-code/continuous-hardening/artifacts/qa_task167_address_intent.py --self-test
```

Review is by the same agent. No installed parity, host/TAP/IPv6 execution,
long-session renewal, durable recovery, DNS, traffic, controller or full VPN
acceptance follows from this input and caller-memory component.
