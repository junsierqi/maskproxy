# Fresh original core resume identity and receipt

TASK206 / REQ206 repairs a confirmed integration defect in the
[scoped UDP parent](windows-udp-policy-parent.md). During preparation for native
acceptance,the unchanged Windows API was inspected:it requires
`NativeWindowsProcess.resume(expected)` and returns a typed `ResumeReceipt`.
TASK205 called `resume()` without the identity;its permissive fake method hid
the mismatch. TASK205 source/fixture results remain historical and never claimed
native parent acceptance.

## Confirmed before result

`build/task206-plan/probe_before.py` binds the actual original method to an
explicit fixture core. The original parent produces
`TypeError: NativeWindowsProcess.resume() missing 1 required positional argument: 'expected'`
before entering that method body or invoking any DLL. Fake core/graph cleanup
is known retired;the first error remains original. This is fixture-only
adapter evidence,not a real native core run. Its immutable JSON is
`build/task206-plan/resume-contract-before.json`;the probe pins old parent hash
`285006928583810d71e27802529373aeaf4a6878a69b3840a1ec43afe45a2907`
and refuses against changed source before any native method body.

## Product correction

`_check_core()` now retains/returns the exact original freshly observed
`ChildIdentity`,after original Stage pins/core suspension/actor checks. It no
longer discards that object into a dictionary. After the latest live policy
presence check,`resume_core()` passes that fresh original to the same original
core's `resume(identity)` exactly once.

Confirmation requires exact `ResumeReceipt` and `ChildIdentity` classes,
receipt identity equal to that fresh original,exact integer previous_count1,
original core resume_attemptedTrue,exact integer resume_result1,suspendedFalse
and primary_threadNone. A dictionary,foreign identity,boolTrue count/result,
missing receipt or unknown native state cannot mark confirmed resume. Attempted
and confirmed resume remain separate outcome facts;failure retires core before
policy/pins according to the unchanged graph. No saved/caller identity or
receipt grants operation authority,and no retry is introduced.

The original NativeWindowsProcess implementation is byte-identical. Its
identity recheck,ResumeThread return1,primary-thread CloseHandle and original
Job controls are not relaxed or made optional. Other95 SDK files,Stage9a9b,
Stage tests41,roots,capsules,metadata,frozen86 and history stay exact. SDK96/
source142 counts remain unchanged;only parent/test hashes advance. The public
Windows gate remains refused and core argument/account/network approval remain
the calling controller's responsibility.

## Actual-method fixtures and verification

The fixture now requires `expected`,uses actual identity/receipt dataclasses,
checks original object binding and retires its modeled primary thread. The old
alias-result test updates its wrapper parameter while all29 old test assertion
trees remain unchanged. Five new tests cover actual signature refusal,the real
unchanged resume method body and wrong receipt type/count/identity.

The real method body executes with explicit ResumeThread/CloseHandle and
core/channel substitutes. It calls each API substitute once with the original
thread33,clears primary_thread and returns its actual typed receipt. No real
DLL/process/thread transition occurs;this closes the mock interface gap without
claiming Windows native acceptance.

34 parent plus41 Stage tests pass:75/0skip. QA4 source models pass1.232s;
related394/0skip19.117s,builder11/entry5,Ruff/format/scoped diff and document links
pass. Source142/SDK96/package98,all other95 SDK files,old29 assertions,unchanged
native code,Stage/roots/capsules/frozen84SDK/86inputs/history are verified.
No corrected product test failure occurred. Draft lint/gate preparation was
corrected before source acceptance;no assertion or security limit was relaxed.

Raw acceptance cohort `task206-resume-h_mqv2_y` retains executed QA,source/test copies
and original75-test log. QA SHA256 `513216b8d7470e6df58c2a62424eb448003895d76d115f567e7d7bc56bd9bf97`;
audit SHA256 `5adaff53d7bc43042c1e1d496224492fcb5f0a3dd554a2875c4744d6874069e8`. Ignored `build/task206-plan/`
preserves the before probe and current logs/checks. Old205 audit/source copies
are untouched and do not become retroactive native proof.

Root commands:

```powershell
build/manager-venv/Scripts/python.exe clients/desktop/test_windows_wfp_udp_parent.py
build/manager-venv/Scripts/python.exe .idea-to-code/continuous-hardening/artifacts/qa_task206_resume_contract.py --self-test
build/manager-venv/Scripts/python.exe build/task206-plan/final_check.py
```

Next is actual approved native scoped parent/Stage composition with consistent
original product class identities. Installed96,parent/core/policy abrupt crash
ordering,global network policy/routes/DNS/ownership recovery/device-switch/fullVPN
and MB5 remain open. This destination BLOCK supervisor cannot activate a complete
VPN or global killswitch. No separate supervisor/subagent or independent review.
Old199/local169/first204 unknown resources and user option1/old logs are preserved.
