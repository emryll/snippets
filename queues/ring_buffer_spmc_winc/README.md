# Single Producer Multiple Consumers Ring Buffer Queue

- `queue.c` is generic, work item specifics are moved away from it for this.
- `main.c` has the testing work item implementation
- The testing is kind of ducktaped together but dont worry about that :-)
    - `queue.c` is what matters...

## Using the snippet
- Producer calls `EnqueueItem` which returns SUCCESS (0) or an error.
- Consumers call `DequeueItem` to pick and process one item. Returns SUCCESS (0) or an error. 
- You can change the content of work items (`QUEUE_ENTRY`)
    - `queue.c` wont be affected by that
- Just change `ProcessQueueItem` to fit your needs
    - Also possibly `InsertQueueItem`, but that shouldnt be necessary

## Running this "test"
You can run the tests several times with this PS snippet per config.
```powershell
for ($i = 1; $i -le 200; $i++) {
    $p = Start-Process .\a.exe -PassThru -NoNewWindow
    $null = $p.Handle                       # keeps the exit code readable
    if (-not $p.WaitForExit(120000)) {      # 2 minute timeout
        $p.Kill(); "HANG on run $i"; break
    }
    if ($p.ExitCode -ne 0) { "FAILED on run $i (exit $($p.ExitCode))"; break }
}
```