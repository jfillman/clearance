- **A running version's grant ends when another tree is applied without a change** (#751): an apply that names no cleared
  change was recorded, but the version that ran before kept its token for as long as nothing else was applied. Now it has its
  7 days again, as after any other release. Two rare cases are closed as well: a version first applied after its 7 days no
  longer keeps a token when a new head follows at once (#752), and the fill after the upgrade no longer writes its answer
  onto a newer run (#753).
