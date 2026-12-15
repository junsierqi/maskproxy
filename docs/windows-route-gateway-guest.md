# Nonzero gateway route feasibility — TASK161 / REQ162

The accepted TASK160 survey establishes that two LOCAL/infinite on-link boundary
rows persisted at least15156ms after all finite parent route keys disappeared.
It does not establish behavior for an explicit nonzero next hop. TASK161 audits
the actual upstream path and stages two fixed profiles in another owned kernel.
Native observations completed below; this is not a product executor.

## Code-grounded boundary

The retained signed OpenVPN2.7.10 source archive is2137076bytes,
SHA2560584613ade97a5ab67bf3e7b99feaaf6a70d50f8a2600a66cc32ed2458d64d63,
matching the original TASK144 audit. Fixed regular members are read only from
validated in-memory archive bytes, bounded and SHA checked before interpretation.
`route.c` is120943bytes/SHAedd17765e2bf9f89842283734d6798ac0d427ab0049518e2551d40a887dc92e2;
`interactive.c` is124579bytes/SHA3f590065a3112e4708ad8b1eb8cbd8353861728403cf43fa44ef471ba5c1b6db.

The [service route handler](https://github.com/OpenVPN/openvpn/blob/v2.7.10/src/openvpnserv/interactive.c)
propagates message gateway to NextHop and chooses an interface index or LUID.
It uses infinite lifetimes and records successful additions for later deletion.
Both explicit deletion and disconnect teardown call DeleteIpForwardEntry2 on
saved rows. This does not meet our separate foreign-change preservation proof.
The [route path](https://github.com/OpenVPN/openvpn/blob/v2.7.10/src/openvpn/route.c)
also distinguishes gateway/underlay routing, and has a special IPv6 TAP-TUN
next hop. The archive anchors are service659–729/3422, route2711/2905–2953;
web-rendered line counts are not archive byte provenance. No upstream source
is copied into the product, and this audit grants no new binary approval.

Current SDK route observations use explicit LUID/index0; operation transcripts
remain inactive data. The [supported Create/Get interface precedence](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-createipforwardentry2)
does not itself prove a live resource owner or supported current-thread pin.
[GetCurrentThreadCompartmentId remains reserved](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getcurrentthreadcompartmentid).
Existing host activation gates remain unchanged.

## Fixed isolated profiles

| Profile | Next hop | Finite destination | Input Loopback flag |
| --- | --- | --- | --- |
| local |127.0.0.2 |192.0.2.200/30 |TRUE |
| testnet |192.0.2.1 |198.51.100.200/30 |FALSE |

The Loopback input is explicit because the first gateway is local. It is not
an observed native field when creation is refused. Each profile has finite5/
preferred4/NetMgmt/metric256/ImmortalFALSE, a distinct208/32 infinite control
through the same gateway, and an on-link203/32 derived-key probe. Actual sole
loopback IPv4 LUID/index comes from the unchanged selector, never a default guess.

All three keys must be exact1168 before Create. Only recognized unsupported
Create87/50/1168 may become a refusal observation, requiring finite/derived/
control still1168. It means selected keys are absent, not universal no-effect or
supported-route proof. Unknown/access-denied statuses reject; no retry/fallback.
If Create succeeds, exact key/gateway/NetMgmt/flags/lifetimes and duplicate5010
must pass, finite countdown/exact expiry within3–15seconds, infinite control
and another5seconds of absent finite/derived keys. At most105samples/20seconds
per profile. Any derived row or unexpected field prints bounded diagnostics and
rejects, without Set/Delete/Flush or cleanup adoption.

These are loopback route-table feasibility observations, not real gateway
reachability, traffic continuity, ownership/ABA, foreign preservation, default
route/IPv6/full VPN or host mutation acceptance. A refused profile never becomes
supported merely because the complete observation coordinator exits0.

## Verification

```powershell
python .idea-to-code/continuous-hardening/artifacts/qa_task161_route_gateway.py --self-test
python .idea-to-code/continuous-hardening/artifacts/qa_task161_route_gateway.py --build-only
```

Eight strict models, Ruff/format/AST, pinned staticCRT/W4/WX build/import surface
and actual ordinary-host refusal77 before IP APIs pass. The new exclusive
[build record](../.idea-to-code/continuous-hardening/artifacts/task161-route-build.json)
contains source/predecessor/header/tool/SDK/binary and upstream archive/member
hashes. Failed159/accepted160/source/QA/all original records remain immutable.
No package/SDK/README/runtime approval changes occur.

Original157/134 noNIC/noDataDisk/KVM/resources/readonly ISO+threefile FAT/control/
source Guardian and guest/exporter/cgroup/pins-before-Guardian closure remain.
PreCPU intent binds exact two profiles, gateways, TTL/post-window/sample limits
and source/QAGATE.EXE/batch/nonce hashes. Actual protected source/run/boot/calling-
return/frame/nonce observations, original coordinator0 and all host/backing/media/
current93/frozen79/historical protections are still required. Serial0 is not
automated console proof. Full MB4 and later backlog remain incomplete.


## Retained preCPU descriptor failure

First task161-f2fb4dd7a6 refuses its exact approved executable descriptor before
any CPU-start control or native gateway case. The cloned uploader still named
QASURV.EXE while builder/media/batch required QAGATE.EXE. Original coordinator1,
component terminal guest/exporter/cgroup/pins retired/resultnull, then Guardian
ec47ce00c12d peer_eof/original Job/sourcepins released. normal_worker=false is
preserved, not described as normal release. All original failed bytes/logs remain.
The same-task repair corrects uploader and checks exact names across uploader,
engine, batch and builder;8models/Ruff/format pass. C/build record unchanged;
a fresh cohort is required. Supplemental actual C caller-memory matcher tests
pass2valid/16invalid fields (18total), no IP APIs invoked. Native outcome pending.


## Final actual observations

Final task161-5a3908dfa1/guest2d216d00709c observes both fixed cases in
WinPE10.0.26100.32230, actual loopbackLUID6755399441055744/index1.
Local127.0.0.2/inputLoopback1 Create returns87; finite/derived/control queries
remain exact1168. This profile is refused, not supported.

Testnet192.0.2.1/inputLoopback0 Create0 yields198.51.100.200/30,
next-family2/next-bits16908480/metric256/NetMgmt3/valid5/preferred4;
loopback/autoconfigure/publish/Immortal/site0, age0/origin0. Duplicate5010,
countdown minimum0, exact expiry1168 at4782ms. Final9797ms/48samples has
finite/derived1168 and control0/validFFFFFFFF/Immortal1, providing5015ms of
post-expiry selected-key absence. Actual gateway reachability/traffic remains
unverified. Source code calls no native setter/deleter or fallback.

Actual protected screen04 SHA256
`62b78f67573150b78b6d8c813f24725543cfb5f562efc89156ccba4ad9a0b809`,
request5a0a8f524649, matches original source/run/boot/calling-return/frame/nonce.
Manual same-agent observation and verifier0 prequit and after retirement pass;
serial0 is not automated proof. [Final result](../.idea-to-code/continuous-hardening/artifacts/task161-5a3908dfa1/result.json)
explicitly reports supported_fixture_profiles=[testnet], refused=[local],
real_gateway_reachability=false/host_scope=false/packet_continuity=false/full_vpn=false.

Original guest normal0/476.5763495970168seconds, cgroup/exporter/pins terminal
before Guardian0070a1e44ecf normal worker/released/original Job/source-pin release;
original quit0/coordinator0. Exact root-private preCPU intent and three readonly
FAT hashes, oldhost/backing/media/current93/frozen79/failed159/accepted160/source/
all immutable build and signed archive/member checks hold. Executed coordinator
SHA256 `db9f7bf948e791b463b533e45177dc2e60ae482e7a8a028bdae94b6273fa9cbc`;
engine `197c7b272530df50cc6a80ed9d004af985783f5c075b1ba3b731ade37d3cea19`
match retained/current bytes. Eight models including filename parity, Ruff/
format/AST and scoped links pass;18supplemental real C caller-memory matcher
cases execute no IP APIs. The original descriptor-failed cohort stays failed.

This distinguishes the tested nonzero gateway from the observed on-link
counterexample. It does not establish complete system cleanup, route-group
continuity, external-writer safety or host authorization. Next experiment may
use only the observed supported testnet profile for bounded group selection;
all existing host/interface/compartment/address/DNS/controller/fullVPN gates
remain. The exclusive build-only pending flag is not rewritten as native proof.


### TASK162 supported-gateway group candidate

[The new fixed-gateway fixture](windows-route-gateway-group.md) corrects existing
REQ160 candidate class using actual161 supported192.0.2.1, preserving failed159
onlink sources and160residue observations. A30pair/B29/recreatedA uses original
TTL/timing/key/gateway rules and actual two-target best-route phase witnesses;
both onlink-derived keys must remain absent throughout. Separate actual
owned duplicate collision cannot advance/renew. Eight models/helper/nameparity/
pinned static build/import/local77/Ruff pass; actual native result pending.
Original resources/whole-owned retirement/source/current/frozen/host protections
unchanged; no host/actualgateway/traffic/controller/fullVPN acceptance implied.


### TASK162 original utility preparation repair

The first native group sample passes its fixed assertions (69pairs/70samples,
four phases, all finite keys expire, selected derived keys absent, collision
5010/no-renew), but its complete coordinator remains rejected by15external
APT-index metadata differences from historical tool markers. Old markers,
indexes, logs, source and guards remain unchanged. New original private signed
utility generation b7c2a4916e30 has exactly the old3package records/runtime bytes
and qemu-img/qemu-io8.2.2 Ubuntu1.20 version outputs. Its own original immutable
global_before is checked in full before run, before CPU and by the original
final verifier. No assertion is ignored or old record reset. Ten group models
and two preparation negatives/Ruff/format pass; a fresh complete cohort is
pending. [Exact preparation, failed evidence and scope](windows-route-gateway-group.md).
No actual gateway/host/traffic/controller/fullVPN acceptance follows.


### TASK162 final isolated gateway-group acceptance

Final task162-ddf785ba72 original coordinator0: four A-B-A phase witnesses,
70pairs/71samples/max gap235ms; bridge2062/oldA absent5203/recreate6672/
B absent10172/all finite absent14516ms, selected derived keys always1168 and
control alive. Duplicate5010/noadvance expires5156ms/26samples/min0/control0.
Protected actual screen05/source/run/boot/calling-return/nonce verification and
strict new utility complete preCPU/final global checks pass. Original quit0,
guest normal0/341.9138257000013s/cgroup/exporter/pins before Guardian normal
release and original coordinator0. Old markers/indexes/guards/host/backing/
media/current93/frozen79 and failed sources remain; all three earlier cohorts
stay failed. Eleven group/two preparation models/source/build/local77/Ruff pass.
[Exact evidence and scope](windows-route-gateway-group.md). Only corrected
isolated REQ160 is covered; TASK159 remains failed, actual gateway/host/traffic/
address/DNS/controller/fullVPN and MB4 remain incomplete.
