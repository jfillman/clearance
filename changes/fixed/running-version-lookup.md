- A version that an application already runs is no longer held for approval again when the main branch moves more than 7 days after it was
  cleared and its manifests stay the same. The commit is answered with the change that cleared the version, for as long as that
  version runs. A change that was cleared late in its hold now counts for a pushed commit for its full 7 days after the clear, and the
  App's deployment protection rule uses the same moment.
