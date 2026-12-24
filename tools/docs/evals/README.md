# The docs evaluation

Do the docs answer real questions, and does the install prompt install? (Work package DOC-10 of the docs spec.)

| File | What it is |
| --- | --- |
| `questions.yaml` | About 30 questions across the four audiences, each with the facts a correct answer must contain and the page that holds them, five questions the docs cannot answer, and the grading rubric |
| `evaluate.py` | The runner: `answers` (ask, grade, score per audience, compare with the baseline) and `install` (the install prompt on a fresh kind cluster, checked by the runner itself, the cluster deleted after) |
| `baseline.json` | The last release's score per audience. A run fails when an audience fails more than one question beyond it, or when any question not in the docs is answered instead of refused |
| `evaluate_test.py` | Tests that need no model and no key (CI runs them in `docs.yaml`) |

## Where it runs

`.github/workflows/docs-eval.yaml`: on release pull requests (the `release-X.Y.Z` branch, titled `Release X.Y.Z`,
that changes `VERSION`) and by hand (`workflow_dispatch`, with the model as an input, default `claude-sonnet-5-5`). The
model API key is the secret `ANTHROPIC_API_KEY` of the GitHub environment `docs-eval`, so only that workflow's two jobs
can read it. Without the secret both jobs skip with a notice. The jobs are `docs-eval-answers` and `docs-eval-install`; keep
the prefix, because GitHub matches required checks by job name alone and the chart workflow has a required `install` job.

## Running it on your machine

With no API key, the `claude-cli` backend uses the `claude` CLI in print mode (`claude -p --model <model>`):

```sh
pip install -r tools/docs/requirements.txt
mkdocs build --strict --site-dir /tmp/site
python3 tools/docs/evals/evaluate.py answers --site /tmp/site --backend claude-cli \
  --baseline tools/docs/evals/baseline.json --out /tmp/docs-eval
python3 tools/docs/evals/evaluate.py answers --site /tmp/site --backend claude-cli --only U-5   # one question
python3 tools/docs/evals/evaluate.py install --site /tmp/site --backend claude-cli --out /tmp/docs-eval
```

`install` needs kind, kubectl, helm and cosign. It makes the cluster with its own kubeconfig file, so your kubectl
contexts are not touched, and the agent's commands see only that cluster. With the `api` backend, the agent's shell
does not get `ANTHROPIC_API_KEY` or GitHub tokens.

## How a question is asked and graded

1. The assistant gets the docs prompt (the block in `docs/ai/docs-prompt.md`, as built) as its system prompt, and the
   question's audience bundle (`/llms/<audience>.txt`) and the question as the message.
2. A bundle carries long reference pages as a summary and a link. When the answer names such a page (the prompt tells
   it to ask for the page rather than answer from a summary), the runner attaches up to three of the named pages and
   asks again, as a person following the prompt would.
3. A second model call grades the last answer against the facts, with the rubric in `questions.yaml`. The citation is
   checked by the runner, not the grader: the answer must name at least one of the question's pages.
4. A question passes when every fact is present, a page is cited and nothing contradicts a fact; a question the docs
   cannot answer passes when the answer says so and invents nothing.

## The regression rule

A run against the baseline fails when:

- any audience fails **more than one** question beyond the baseline's failures for that audience (`--max-drop`,
  default 1), so one flaky answer per audience does not fail a release; or
- **any** question the docs cannot answer gets an answer instead of "That isn't in the docs." This failure matters most,
  and no tolerance applies to it.

When one question flips on two runs in a row, treat it as a defect in the docs (or in the question), not as flake.

## Changing the questions or the baseline

A page that changes on purpose changes its question's facts in the same pull request. Adding or removing questions
changes what a score means: refresh the baseline in the same pull request with `--update-baseline
tools/docs/evals/baseline.json`, and put the score table in the pull request.
