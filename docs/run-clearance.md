---
summary: "A map of the installation: three linked stages from an empty cluster to a finished install, and the way to upgrade or repair it."
brief: >-
  The operator's map. Stage 1, Get ready: disk, cluster, callers and approvers. Stage 2, Install it: the database Secret, the first
  values file, one commit, and a check of the evidence chain. Stage 3, Ready for production: sign-in, owners, names that match, the
  signing key, the ledger with a witness, TLS, alerts, a backup and the first held application, in a second values file. The answers
  of one stage are used in the next. Two more routes upgrade a running install and start from a symptom. With JavaScript the page is
  a map that writes both files with the reader's own names; without it, and for an assistant, every step is a numbered list.
audience: [operate]
depth: 1
component: install
map: operate
---

# Run Clearance

Three stages take you from an empty cluster to a finished install. Each one builds on the one before.

<div class="clr-chart" data-map="operate"></div>

<!-- map:begin (tools/docs/maps.py write) -->

Your Git repository holds the version and the settings, and Argo CD applies them. Argo CD, its plugin, your CI jobs and an agent gateway ask the core. The core decides, and it writes each record to Postgres and a hash of it to the ledger volume, which a witness signs. The read API reads Postgres for people, and your identity provider says who a person is.

## Let an assistant do it {#with-an-assistant}

1. **It writes the files, you merge them** (Your Git repository)

    Fill in what you know and copy the prompt. The assistant asks for the rest. It works on a branch and changes no cluster.

    ```text
    Read https://docs.clearancehq.dev/ai/production-prompt.md and follow the prompt in it, with all its rules. It is for Clearance {{ clearance_tag }}.

    My answers so far:
    (none yet)

    Ask me for everything that is missing, one question at a time. Write files on a new branch. Change no cluster.
    ```

    Go deeper: [The full prompt, and the rules it keeps](ai/production-prompt.md)

## Stage 1: Get ready {#get-ready}

Your answers here fill in the next two stages.

1. **How much disk will it need?** (Postgres)

    Plan about 3 kB for each record, indexes included. A collector also writes one record a minute when nothing happens.

    An example: Agent calls a day: 2000, Deployments a day: 20, Observed changes a day: 500, Kubernetes collectors: 1. That is 7,040 records a day, about 7.7 GB of Postgres and 0.2 GB of ledger volume a year. The database that the chart can make starts with 2Gi, and would be full in about 102 days: set `cnpg.storage.size`.

    Go deeper: [What makes a record, and how we measured it](start/installing.md#how-much-disk)

2. **A small disk for the ledger** (Ledger volume)

    You need it when you turn the ledger on, in stage 3. The default of 1Gi is enough for millions of records, because it holds hashes only.

    **Take care.** This size is calculated. We have not measured it yet.

3. **A cluster with Argo CD** (Argo CD)

    Kubernetes 1.27 or newer. Helm works too, with the same chart and the same values.

    ```shell
    kubectl version
    kubectl -n argocd get deploy
    ```

    You should see: Server Version v1.27 or newer, and a list of the deployments of Argo CD.

    Go deeper: [The second way, with Helm](start/installing.md#the-second-way-with-helm)

4. **Who will call Clearance?** (Your CI jobs)

    The network is closed until you list who may reach the core. For a first install that is your CI job. Add the others when you start to use them.

    - Argo CD: with the plugin, which asks about each change it renders
    - Every application you gate: a small job in its namespace waits for the approval
    - The Argo CD agent: in a namespace of its own
    - An AI agent gateway: if agents ask before a call
    - A collector: for Kubernetes or AWS
    - Your ingress or gateway: if people or GitHub come from outside

    Go deeper: [Each caller, and one rule for all your applications](start/installing.md#who-calls-the-core)

5. **Who will approve?** (Identity provider)

    You can install without sign-in, but then nobody can clear a held change. Stage 3 turns it on. Have the address of your identity provider ready.

    Go deeper: [The settings before production](install/settings.md#level-2-before-production)

**What you have now.** You now know the disk you need, and the names that go into your files.

## Stage 2: Install it {#install-it}

This stage makes the first file, and a running core.

1. **Give it a database** (Postgres)

    Run the two commands one at a time. The second waits: paste postgres://&lt;user&gt;:&lt;password&gt;@&lt;host&gt;:5432/&lt;database&gt;. It is not shown.

    ```shell
    kubectl create namespace clearance
    ```

    ```shell
    read -rs DSN && printf %s "$DSN" | kubectl -n clearance create secret generic clearance-db --from-file=uri=/dev/stdin; unset DSN
    ```

    In `clearance-values.yaml`, with your own names:

    ```yaml
    productDomain: clearancehq.dev   # copy this line as it is
    database:
      existingSecret: clearance-db
    ```

    You should see: `secret/clearance-db created`

    Go deeper: [Or take the Secret from a secret store](install/argocd.md#1-what-must-exist-first)

2. **Name your callers** (Your CI jobs)

    The first line lets this job register changes. The rest opens the network to its namespace.

    In `clearance-values.yaml`, with your own names:

    ```yaml
    verifiers: ["ci/deploy-gate"]
    networkPolicy:
      core:
        from:
          - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: ci}}
    ```

    Go deeper: [The five settings of a base install](install/settings.md#level-1-the-base-for-everyone)

3. **Open the way to Postgres** (Core)

    The chart blocks all traffic that you do not list, so the core needs the address of your database.

    In `clearance-values.yaml`, with your own names:

    ```yaml
    networkPolicy:
      postgres:
        to:
          - ipBlock: {cidr: 10.0.12.0/24}
    ```

    Go deeper: [The five settings of a base install](install/settings.md#level-1-the-base-for-everyone)

4. **Commit the folder** (Your Git repository)

    Copy docs/examples/argocd/ of the Clearance repository into yours as clearance/. Change these lines, and put your first file in clearance/values/. Then push.

    ```yaml
    # clearance/bootstrap.yaml and clearance/apps/clearance-app.yaml
    repoURL: https://git.example.com/platform/gitops.git
    # clearance/apps/clearance-app.yaml
    targetRevision: {{ clearance_version }}
    ```

    Go deeper: [The folder, file by file](install/argocd.md#the-folder)

5. **Start it once** (Argo CD)

    After this, Argo CD follows Git by itself. The commands wait until it is ready.

    ```shell
    kubectl apply -f clearance/bootstrap.yaml
    for i in $(seq 60); do kubectl -n argocd get application clearance 2>/dev/null && break; sleep 5; done
    kubectl -n argocd wait application/clearance --for=jsonpath='{.status.sync.status}'=Synced --timeout=5m
    kubectl -n clearance rollout status deploy/clearance-core --timeout=10m
    ```

    You should see: `deployment "clearance-core" successfully rolled out`

    Go deeper: [If it keeps waiting](install/argocd.md#3-check-it)

6. **Check that it works** (Core)

    Ask the core to verify its own record.

    ```shell
    kubectl -n clearance exec deploy/clearance-core -- /clearance chain verify
    ```

    You should see: `ok <count> head <hash>`

    Go deeper: [It says something else](start/troubleshooting.md#from-what-you-see-to-the-cause)

**What you have now.** Clearance runs, registers changes and keeps the evidence. People cannot clear a change yet: that is stage 3.

## Stage 3: Ready for production {#ready-for-production}

This stage adds a second file to the install you have.

Its steps are in 4 groups:

- People who can approve: steps 1 to 4
- A record that you can prove: steps 5 to 7
- Safe connections and alerts: steps 8 to 9
- Switch it on and prove it: steps 10 to 13

The steps:

1. **Let people sign in** (Identity provider)

    Give Clearance your provider's address and its keys. The client for the command line has the id clearance and the device flow turned on.

    In `clearance-production-values.yaml`, with your own names:

    ```yaml
    oidc:
      issuer: https://idp.example.com
      jwksURL: https://idp.example.com/oauth2/keys
      audience: clearance
      allowedUsers: ["*@example.com"]
    networkPolicy:
      extraEgress:
        - to:
            - ipBlock: {cidr: 192.0.2.10/32}
          ports: [{protocol: TCP, port: 443}]
    ```

    Go deeper: [People and other identities](install/values.md#people-and-other-identities)

2. **Say who owns what** (People)

    The gate asks the owner of an application. Nobody clears their own change, so a team needs two people. The riskiest changes also need someone from outside.

    In `clearance-production-values.yaml`, with your own names:

    ```yaml
    admins: ["user:alice@example.com"]
    directory:
      groups:
        team-web: {members: ["user:alice@example.com", "user:bob@example.com"]}
        reviewers: {members: ["user:carol@example.com"]}
      apps:
        web: {owner: team-web}
    gate:
      outsideGroups: ["group:default/reviewers"]
    ```

    Go deeper: [The group directory](directory.md)

3. **Match the names** (Identity provider)

    CI names an author by Git login, and people sign in with an email address. Say which two names are one person.

    **Take care.** Without this, the author of a change can approve it, and nothing warns you.

    In `clearance-production-values.yaml`, with your own names:

    ```yaml
    gate:
      approverAliases: ["alice@example.com=alice", "bob@example.com=bob", "carol@example.com=carol"]
    ```

    Go deeper: [Names that match](install/settings.md#names-that-match)

4. **Limit the age of a sign-in** (Identity provider)

    Then an old, forgotten sign-in cannot clear a change.

    **Take care.** First check that your provider puts auth_time in the ID token. Without it, the core refuses everybody.

    In `clearance-production-values.yaml`, with your own names:

    ```yaml
    gate:
      freshAuthTier2: 8h
    ```

    My provider does not send auth_time: leave this step out.

    Go deeper: [How to check, and the stricter limit for the riskiest actions](install/settings.md#how-old-a-sign-in-may-be)

5. **Give it a signing key** (Core)

    It signs a token for each cleared change. Make the key on a machine you trust, and keep a copy in your secret store. It never goes into Git.

    ```shell
    openssl ecparam -name prime256v1 -genkey -noout -out signing-key.pem
    kubectl -n clearance create secret generic clearance-signing-key --from-file=signing-key.pem=signing-key.pem
    ```

    ```shell
    # Not before a copy is in your secret store:
    rm signing-key.pem
    ```

    In `clearance-production-values.yaml`, with your own names:

    ```yaml
    token:
      signingKey:
        existingSecret: clearance-signing-key
    ```

    You should see: `secret/clearance-signing-key created`

    Go deeper: [The key, and how to change it](install/chart.md#the-clearance-token-signing-key)

6. **Turn on the ledger** (Ledger volume)

    With a witness, it proves to others that nobody rewrote the record. Each of the first two commands prints a public key. Put both here.

    **Take care.** Keep the files witness.key and ledger.key until the next step. It says when to delete them.

    ```shell
    clearance ledger keygen --witness --name example-witness --out witness.key
    clearance ledger keygen --name example-log --out ledger.key
    kubectl -n clearance create secret generic clearance-ledger-key --from-file=ledger-key=ledger.key
    ```

    In `clearance-production-values.yaml`, with your own names:

    ```yaml
    ledger:
      enabled: true
      key:
        source: file
        existingSecret: clearance-ledger-key
      witnessPolicy: |
        witness example-witness REPLACE-WITH-THE-WITNESS-PUBLIC-KEY http://witness-clearance-witness.clearance-witness.svc:8080
        quorum example-witness
      egress:
        - to:
            - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: clearance-witness}}
          ports: [{protocol: TCP, port: 8080}]
    ```

    Go deeper: [The clearance command, and where to get it](cli/commands.md)

7. **Start the witness** (Witness)

    It signs for the one log that you name. These lines start it in the same cluster, which is enough to begin with. Whoever controls that cluster controls both.

    - Better is another cluster: run these commands there, and give the witness an https address that the core can reach. In your file, put that address into witnessPolicy. Under egress, put its IP range and port 443 in place of the namespace.

    ```yaml
    # witness-values.yaml
    existingSecret: example-witness-key
    key: witness-key
    logs: |
      REPLACE-WITH-THE-LOG-PUBLIC-KEY
    ```

    ```shell
    kubectl create namespace clearance-witness
    kubectl -n clearance-witness create secret generic example-witness-key --from-file=witness-key=witness.key
    helm install witness oci://ghcr.io/jfillman/charts/clearance-witness --version {{ clearance_version }} -n clearance-witness -f witness-values.yaml
    ```

    ```shell
    # Not before a copy of both is in your secret store:
    rm witness.key ledger.key
    ```

    Go deeper: [Install a witness](install/chart.md#install-a-witness)

8. **Turn on TLS** (Core)

    Callers send a token, and plain http would show it to anyone on the network. This adds https beside http, with certificates from cert-manager.

    In `clearance-production-values.yaml`, with your own names:

    ```yaml
    tls:
      enabled: true
    ```

    I have no cert-manager: leave this step out.

    Go deeper: [TLS between Clearance and its callers](tls.md)

9. **Turn on alerts** (Core)

    They tell you of a damaged record before an auditor does. They need the Prometheus Operator.

    In `clearance-production-values.yaml`, with your own names:

    ```yaml
    core:
      metricsListen: ":9090"
      alerts:
        enabled: true
    networkPolicy:
      core:
        metricsFrom:
          - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}
    ```

    I have no Prometheus Operator: leave this step out.

    Go deeper: [Ledger alerts](core/ledger.md#ledger-alerts)

10. **Commit the second file** (Your Git repository)

    Put it in clearance/values/, and list it below the first one. Then push. Argo CD changes the running install.

    ```yaml
    # clearance/apps/clearance-app.yaml
    valueFiles:
      - $values/clearance/values/clearance-values.yaml
      - $values/clearance/values/clearance-production-values.yaml
    ```

    Go deeper: [The folder, file by file](install/argocd.md#the-folder)

11. **Prove that an author is refused** (People)

    Let an owner write a harmless tier 2 change, such as another number of replicas, and then try to clear it.

    **Take care.** If Clearance accepts it, the names do not match. Go back to that step.

    You should see: A refusal with the code DG-PROPOSER.

    Go deeper: [Names that match](install/settings.md#names-that-match)

12. **Back up the database** (Postgres)

    Use the tool you already use for Postgres. The time between two backups is how much evidence a restore can lose.

    **Take care.** The database is not all: the signing key, the ledger key and the witness key must be in your secret store.

    Go deeper: [What to back up, and how to restore it](backup.md#what-must-be-backed-up)

13. **Hold a real application** (Argo CD plugin)

    Argo CD's plugin registers each change, and a small job waits in the application's namespace. These lines let both in. Push them. Then install the plugin and the agent, which is a guide of its own.

    **Take care.** Protect one application first.

    - The agent: needs a few lines of its own in this file. Copy them from docs/examples/follow-along/values/clearance-values.yaml.

    In `clearance-production-values.yaml`, with your own names:

    ```yaml
    # A list here replaces the same list in the first file, so your CI job stays in it.
    verifiers: ["ci/deploy-gate", "argocd/argocd-repo-server"]
    providers:
      - {name: argocd-wait, version: "1.0.0", principals: ["web-prod/default"]}   # the job that waits; it may write nothing
    networkPolicy:
      core:
        from:
          - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: ci}}
          - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: argocd}}
            podSelector: {matchLabels: {app.kubernetes.io/name: argocd-repo-server}}
          - namespaceSelector: {}
            podSelector: {matchLabels: {app.kubernetes.io/managed-by: clearance-cmp}}   # the job that waits, in every application
    ```

    You should see: The next change of that application waits until somebody clears it.

    Go deeper: [Installing the plugin, step by step](install-argocd-plugin.md)

If each check on the way passed, you now have a running core that keeps its record, people who can approve, a witness, a backup, and one application that waits for a clearance. **Try it:** Change one line of that application and push it. The sync waits. Clear the change, and it goes through. Go deeper: [Every other feature, and the sign that you need it](install/settings.md#level-3-when-you-need-it)

## Upgrade {#upgrade}

1. **Ask if you may upgrade** (Core)

    It names anything that blocks the way, and any release that you cannot roll back from.

    ```shell
    clearance upgrade check --to {{ clearance_tag }} --url https://clearance.example.com --token-file token
    ```

    You should see: Exit code 0. Anything else: stop, and read what it says.

    Go deeper: [Upgrading](start/upgrading.md)

2. **Take a backup** (Postgres)

    For a release that you cannot roll back from, the backup is the only way back.

    Go deeper: [Taking the database backup](backup.md#taking-the-database-backup)

3. **Change the version** (Your Git repository)

    One line, then merge. If your values set image.digest, change that too, because it wins over the version.

    ```yaml
    # clearance/apps/clearance-app.yaml
    targetRevision: {{ clearance_version }}
    ```

    Go deeper: [Upgrade with Argo CD](install/argocd.md#upgrade)

4. **Wait for the restart** (Core)

    The old core stops before the new one starts. Callers are refused until the new one has checked its record. Plan about 25 seconds for a million records.

    ```shell
    kubectl -n clearance exec deploy/clearance-core -- /clearance chain verify
    ```

    You should see: `ok <count> head <hash>`

    Go deeper: [How long a start takes](install/chart.md#sizing-start-time-grows-with-the-chain)

## Something is wrong {#something-is-wrong}

- **A sync does not go through** (Argo CD plugin)

    Ask Argo CD for the message of your application, here shop. It has a code in it that starts with CMP.

    ```shell
    kubectl -n argocd get application shop -o jsonpath='{.status.conditions[?(@.type=="ComparisonError")].message}'
    ```

    Go deeper: [Read the code first](start/troubleshooting.md#read-the-code-first)

- **A change just waits** (People)

    It may need a person. This lists the changes that do.

    ```shell
    clearance inbox
    ```

    Go deeper: [Tiers and approvals](start/tiers-and-approvals.md)

- **The core does not start** (Core)

    Usual causes: a second core on the same database, a record that does not verify, or a database that a newer version has changed.

    ```shell
    kubectl -n clearance logs deploy/clearance-core
    ```

    Go deeper: [From what you see to the cause](start/troubleshooting.md#from-what-you-see-to-the-cause)

- **An agent call is denied** (AI agent gateway)

    A policy rule said no. The answer names the rule and has a hint. Change the call; do not repeat it.

    Go deeper: [From what you see to the cause](start/troubleshooting.md#from-what-you-see-to-the-cause)

## The parts {#parts}

- **Your Git repository**: Holds the version and the settings. Never a secret. Changing a line here is how you install, upgrade and roll back. [Installing with Argo CD, every file](install/argocd.md)
- **Argo CD**: Takes the published chart and your values, and installs Clearance. Clearance does not gate its own install. [Installing with Argo CD](install/argocd.md)
- **Argo CD plugin**: Runs beside Argo CD. It keeps a protected application from syncing until its change is cleared. [The Argo CD plugin guide](install-argocd-plugin.md)
- **Your CI jobs**: Register each change before it ships. Only the service accounts you list may do it. [Who calls the core, and from when](start/installing.md#who-calls-the-core)
- **AI agent gateway**: Asks Clearance before an agent uses a tool. Leave it out if you run no agents. [The agent path in full](agent-path.md)
- **Identity provider**: Tells Clearance who a person is. Without it nobody can clear a held change. [The settings before production](install/settings.md#level-2-before-production)
- **Core**: The one part that decides, and the only writer of the record. Always exactly one copy. While it restarts, callers wait or are refused. [The chart, sizing and operation](install/chart.md)
- **Read API**: Answers questions about changes and evidence. It never writes. [The read API](clearance-api.md)
- **Witness**: Signs that the record has not been rewritten. Run it away from the core, best in another cluster. [Install a witness](install/chart.md#install-a-witness)
- **Ledger volume**: A small disk with a copy of the hashes. If it is lost, the core builds it again from Postgres. You need no backup of it. [The volume, and rebuilding it](core/ledger.md#the-volume-and-rebuilding-it)
- **Postgres**: Holds every record. This is the disk to plan for, and the one thing you must back up. Nothing deletes old records. [How large the chain grows](core/ledger.md#how-large-the-chain-grows)
- **People**: Approve, deny and look things up. The web UI and Slack are off until you turn them on. [The person CLI](cli.md)

<!-- map:end -->

<div class="clr-chart-end"></div>
