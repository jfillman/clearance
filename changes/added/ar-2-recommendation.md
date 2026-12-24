- Behaviour report (beta): each agent now has a recommendation, widen, hold or narrow, with the rule that produced it
  and the figures it read, and the report has a digest a definition review can cite. It changes nothing: a wider limit
  still goes through `POST /v1/definitions/review`. The thresholds are fixed
  (50 verified decisions to widen, more than 2 pressed refusals to narrow). clearance-api contract 1.3.0.
