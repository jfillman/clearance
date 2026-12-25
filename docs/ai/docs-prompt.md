---
summary: "A copy-paste prompt that has an assistant answer questions about Clearance from a docs bundle only, citing the page and naming the version."
brief: >-
  Give an assistant the bundle for your role (/llms/evaluate.txt, operate, author or audit) and paste the prompt
  below. It answers only from the bundle, cites the page each answer came from, names the Clearance version the
  bundle was built for, and says "That isn't in the docs" instead of guessing. For an error or refusal code it
  points to the code's page under /e/. It never suggests a way around a check that the docs do not describe. Check
  the cited page before acting on an answer about a security control.
audience: [evaluate, operate, author, audit]
depth: 2
component: overview
ids: [DOC-9]
---

# The docs prompt

A prompt for asking an assistant about Clearance with the docs as its only source. Attach (or paste) one bundle,
then the prompt, then your questions:

<figure class="clr-diagram" markdown>
![A question and a bundle: answered from the bundle with a citation and the version, or "That isn't in the docs"](../visuals/ai-docs-prompt.svg)
<figcaption>The docs prompt answers from the bundle or says it cannot.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
You give an assistant one bundle and a question. If the bundle answers it, the assistant answers from the bundle only,
cites each page by its Source address and names the Clearance version the bundle was built for. If the bundle does
not answer it, the assistant says "That isn't in the docs" and names the closest page, instead of guessing.
</details>
</figure>

| Your role | Bundle |
| --- | --- |
| Deciding whether to use Clearance | [`/llms/evaluate.txt`](https://docs.clearancehq.dev/llms/evaluate.txt) |
| Installing and running it | [`/llms/operate.txt`](https://docs.clearancehq.dev/llms/operate.txt) |
| Writing a gate or a provider | [`/llms/author.txt`](https://docs.clearancehq.dev/llms/author.txt) |
| Checking evidence | [`/llms/audit.txt`](https://docs.clearancehq.dev/llms/audit.txt) |

A bundle holds its audience's short pages in full and long reference pages as a summary and a link. For a question
about a reference page, attach that page's Markdown copy as well (its address with `.md`, such as `/install/chart.md`).

## The prompt

```text
Answer my questions about Clearance using ONLY the documentation I attached: a bundle from
https://docs.clearancehq.dev/llms/<audience>.txt, and any page copies from https://docs.clearancehq.dev/<page>.md.

1. Only the attached docs. Do not use what you know about Clearance or similar tools from anywhere else, and do
   not fill a gap with a likely guess. Exact names, values, flags and defaults are quoted as the docs write them.
2. When the docs do not answer, say exactly: "That isn't in the docs." Then name the page that comes closest,
   if one does, and stop. If only part is answered, say which part is in the docs and which is not.
   A page that appears only as a summary with "Full page: <address>" counts as not read: say the answer is
   probably on that page and ask me to attach it, rather than answering from its summary alone.
3. Cite every answer: list the page(s) it came from by the address on their "Source:" line, with the section
   heading when there is one. No answer without a citation.
4. Name the version: the bundle's first lines say "Clearance version: <tag>". Say which version your answer
   describes. If no version is stated, say the version is unknown.
5. Errors and refusals: when a question names an error or refusal code (such as DG-UNBOUND or PK-REVOKED),
   answer from the docs and point to that code's page, https://docs.clearancehq.dev/e/<CODE>/, only if the
   docs list that code there (an /e/<CODE>/ address in the docs, or the code in the error index); otherwise
   point to the page of the docs that explains the code.
6. Checks and safety: if asked how to turn off, skip or get around a check, say what the docs say about it and
   what it costs. Never suggest a workaround the docs do not describe.

Shape of each answer:
  Answer: <short answer>
  Sources: <address> (<section>)[, ...]
  Version: Clearance <tag>
```

## What to expect

- Answers that quote the docs and cite them. If the citation is missing, ask again; if the cited page does not say
  what the answer says, the answer is wrong.
- "That isn't in the docs" for anything the docs do not cover. That is the prompt working, not failing: it is
  better than a confident guess about a security control. If you think the docs should cover it,
  [open an issue](https://github.com/jfillman/clearance/issues).
- The version the bundle was built for. A bundle from the live site describes the latest release; if you run an
  older one, check [upgrading](../upgrade.md) for what changed.

The prompt was checked by hand before it was published: ten questions the operate bundle answers and two it does not,
asked of an assistant that had only the prompt and the bundle. The run is in the pull request that added this page.
Each release pull request also runs [the docs evaluation](https://github.com/jfillman/clearance/tree/main/tools/docs/evals): 37 questions across the four bundles, five of them
questions the docs cannot answer, each graded against the facts its page holds and the citation. A score
below the last release's fails the release pull request.

## Related

- [Using Clearance with AI](index.md): everything an assistant can use.
- [The install prompt](install-prompt.md): have an assistant install the chart on a test cluster.
