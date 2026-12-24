- A foreign evaluation reads the policy once. A bundle reload while a request was being evaluated could let the
  truncated-arguments guard see the old policy and the decision run on the new one, so a call with truncated arguments
  was decided by a rule that needed them instead of being refused `args-truncated`. The native evaluation, policy
  explain and policy view read one policy too.
