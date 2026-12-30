- The files of one tool call have a limit together: 1,000,000 YAML values, counted again for every check that reads them. One text
  keeps its limit of 200,000. A long value now counts as one more for every 64 characters, and an integer may be 4,300 characters
  long, which is Python's own limit for a decimal number. A call past a limit is refused with `R000`, as before. Ordinary files are
  far below all three.
