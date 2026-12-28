# Confezionamento — 2026-12-20
- Sorgenti operativi invariati. Metadati Git e documentazione esterni al payload.
- Evidenze e storico privati esclusi; manifest WURA rigenerato.

## RC15.2-dev5 (engineering candidate)
- Fail-closed host and path preflight before UAC, then repeated in elevated child.
- Explicit system CMD launch with AutoRun and delayed expansion disabled; verified build reused for display/logic.
- Non-elevated preflight-only entry point and report wrapper.
- Synthetic SFC input replaces raw Windows logs; historical evidence retained privately.
- No edits to embedded cache/workspace/self-test payloads; native validation and release authenticity still open.

## RC15.2-dev6 (2026-12-22, engineering candidate)
- UAC cancellation identified by Win32 1223 / HRESULT 0x800704C7; unknown errors return 1, not success. Capture status immediately, without pause.
- Isolated non-elevated CMD bridge preserves the actual batch exit code; preflight uses the same bridge.
- Native UAC acceptance/cancellation still requires the targeted VM delta. No repair engine change.

## 2026-12-22 — engineering preview packaging
- Public-facing documentation and combined repository layout updated; operational code and fixtures unchanged.
- Known limitations are recorded in RELEASE_GATE.md and ../RELEASE_STATUS.md. No stable repair certification or native CI claimed.
