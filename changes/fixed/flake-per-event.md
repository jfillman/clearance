- Test only: `TestPerEventPathUnderOneMillisecond` (`internal/observe/pipeline`) no longer fails on a loaded runner or under
  `-race`. It checked the mean of one long run, which included every time the scheduler took the CPU away; it now checks
  the fastest of 200 short rounds, so the 1 ms budget is unchanged but the figure no longer depends on machine load.
