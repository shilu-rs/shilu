# M10 accessibility acceptance

Run from the repository root with Python, pytest, Playwright and Chrome installed.

```sh
cargo build --locked -p shilu
pytest packages/shilu-ui/tests -k 'a11y or erasure_visibility'
```

The tests start an authenticated loopback server against a disposable store. The `test_a11y` cases send keystrokes without clicking or programmatically focusing controls. The separate partial-receipt test uses browser automation to submit two simulated batches. Use only disposable witnesses for manual erasure checks.

## Keyboard and live regions

The Wave 1B tests inspect browser focus, DOM roles, dialog descriptions and live regions using Chrome on macOS.

| Check | Expected behavior | Automated result |
| --- | --- | --- |
| Search | Press /, enter a query and check that focus stays in search. The result count remains available after the first original loads. No matches, missing sources and pending parsing have distinct messages. | Passed |
| Select | Tab to an original. Use the arrows, Home and End. Space toggles a separately named checkbox. Enter opens the focused original. Escape returns to it. | Passed |
| Quick search | Focus starts in search. Arrow keys select, Enter expands or opens the original, and Escape clears the results. | Passed |
| Narrow screen | At 390 px search and immediately press Enter. Only the new match opens. | Passed |
| Preview | Press E. The dialog names the operation, describes units, decisions and irreversible effects, and starts on Cancel. Tab and Shift+Tab stay inside. Escape restores the opener. | Passed |
| Confirm | Tab to the destructive button and press Enter. A verified count and epoch are announced on the locked screen. Reconnect and open Dependencies to read the receipt. | Passed |
| Reject stale preview | Change the disposable store before confirmation. An alert explains the failure. Focus remains in the dialog and the witness still opens. | Passed |
| Delayed verification | When the epoch advances first, clear the original immediately. Only the verification count and epoch may update the same lock screen. | Passed |

A separate browser test simulates two partial erasures. The lock screen reports 1/2 when only the first witness was verified and 0/2 when the first operation failed before the epoch advanced. Both passed. The rest of the keyboard checks use the native CLI with synthetic data.

## Screen reader listening checks

- [ ] VoiceOver on macOS with Safari. Repeat the keyboard checks with keyboard navigation enabled. Verify the spoken result count, dialog name and impact, return focus and final receipt.
- [ ] NVDA on Windows with Chrome or Firefox. Repeat in browse and focus modes, including checkbox names, the stale-preview alert and return to search.

These two listening checks have not been run. The automated tests do not establish speech output or timing. Record the browser, operating system, screen reader version and any missed or repeated announcements when testing.
