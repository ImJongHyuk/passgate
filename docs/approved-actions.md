# Approved actions

A person approves one exact operation with a Passkey, and passgate itself runs it once. Nothing is
handed out: the cloud credential stays with the locked `passgate` user, and an agent only ever gets
a link and a status.

There are two actions:

- `image-copy` copies one image, named by digest, to one new tag. A tag is never overwritten.
- `kube-apply` applies one rendered manifest to a named target and waits for its Deployments and
  StatefulSets to roll out.

Without `--actions-file` none of this exists, and without `--page-url` passgate works as before.

## How a request goes

```text
agent ── signed request ──> passgate       checks the policy, makes the preview itself
agent <── signed link ───── passgate
agent ── link ──> chat ──> person          opens the page on a phone or Mac, reads, uses a Passkey
person ── code ─> chat ──> agent
agent ── code ───────────> passgate        checks the Passkey answer, repeats the preview,
                                           writes the start to the audit file, runs it once
agent <── status ───────── passgate
```

- The page is a handful of static files on any HTTPS host. passgate never calls it, and it never
  calls passgate. The request travels in the part of the link after `#`, which browsers do not send
  to the host. The page shows it only if passgate's signature is right.
- The preview is made by passgate: from the digests in the registries, or by comparing the live
  objects with what the API server would store. The requester's own words are shown apart from it and
  marked as unchecked.
- At the top the page says how many objects would change and how many differences there are, and how
  many requests this device has sent in the last 24 hours, for actions and leases, so that repeated
  asking is noticed. passgate counts them itself, also the ones it refused. After a restart it only knows
  the accepted requests for actions, from the audit file.
- After the approval passgate makes the preview again. If the differences are not the same, the action
  ends as `changed` and nothing runs. That is why a request may wait for 12 hours.
- **A short gap stays.** `kubectl apply` starts only after that last comparison, and it has to get a
  cluster token and read the objects again. That takes seconds, more with many objects. If somebody else
  changes the same object in between, kubectl applies the manifest on top of it, and the result can
  differ from the preview. Nothing in passgate closes this gap. For images, tag immutability in the
  registry does.
- After an apply passgate compares what the API server returned with the differences that were approved.
  If they are not the same, the action ends as `failed` with that reason, but the objects are applied: check
  the target. Besides the gap above, this happens when a webhook in the cluster answers a dry run in another
  way than the real apply. What changes later, or in the status of an object, is not looked at.
- An approval is good until the request ends, also if the code is held back in between. To take one back,
  see [below](#taking-an-approval-back).
- Damaged, wrong or repeated codes are refused and do not use up the request.
- A restart never runs an action again. One that was cut off ends as `unknown`: check the target.

| Status | Meaning |
|---|---|
| `login_required` | passgate is signed out of AWS. The link shows the AWS address and code. Without a link the login ran out: send the same request again. |
| `pending` | Waiting for a Passkey. The link shows the preview. |
| `running` | Approved. |
| `succeeded`, `failed` | The end, with the step that failed or the workloads that rolled out. Also `succeeded`: there was nothing to do. |
| `denied`, `expired` | Nothing was run. `denied` is also the end of an action that root cancelled or whose Passkey was removed, and `expired` that of an older request when a newer identical one arrives. |
| `changed` | The target changed after the approver saw it. Nothing was run. |
| `unknown` | It may have run, in part or as a whole: passgate was stopped, or a program hung. |

## Commands

```bash
passgate action image-copy --key device.json --wait \
  --source registry.example.internal/team/web@sha256:... --repository team/web --tag 1.4.0
passgate action kube-apply --key device.json --wait --target staging --file rendered.yaml
passgate action status <action id>
passgate answer <code>          # or the code on stdin, also with quotes and line breaks around it
```

Links go to stdout and everything else to stderr. With `--wait` a command prints each link as it is
needed and ends with the action. Exit codes: 0 succeeded (or, without `--wait`, accepted), 1 refused
or another error, 2 wrong command line, 10 denied, 11 expired, 12 changed, 13 failed, 14 unknown.

What a program prints never reaches the requester, the page or the audit file, because kubectl repeats
live values in its errors. They get the step that failed and at most one word about the reason, such as
`Invalid` or `Forbidden`. The full text is in the log of passgate on its host, for root and whoever else
may read the journal there. A manifest that kubectl cannot read gives the same error on any computer:
`kubectl patch --local --type=merge --patch='{}' -f FILE`.

A request that needs AWS starts the login by itself. The code on the page is good for ten minutes
(`login_secs`); after that the same request has to be sent again. passgate signs out after 15 minutes
without an approval or a run. Requests do not count, so an agent can neither keep the login alive nor
end it. If a preview is being made at that moment, passgate lets it finish first, which its time limits
keep to a few minutes.

A device may send 12 requests an hour (`max_requests_per_hour`), refused ones included.

A copy of an image writes the image by its digest first and the tag at the very end. If it fails in
between, the tag is not written, but the image can already be in the destination and can be pulled there by
its digest.

### Taking an approval back

As root on the passgate host:

```bash
passgate-server action list
passgate-server action cancel <action id>
```

This ends a request that waits, and also an approved action that has not begun to change anything: one that
waits for an AWS login or is being compared for the last time. After that it is too late, and the command
says so. Removing a Passkey has the same effect on everything that was approved with it: right before the
run passgate checks that this Passkey is still registered.

An approval has no time of its own that passgate could check. A Passkey signs the challenge that passgate made,
and not when it did so, and the phone's clock could be wrong. So a code that somebody holds back is good for as
long as the request waits (`approval_window_secs`).

**Never act on an AWS login code that arrives in a chat message.** An agent's account could send the
code of its own login, and allowing that would give it your role. Codes appear only on the page.

## What the page shows

Treat everything in a link as readable by everybody in the chat thread, now and later.

passgate compares each live object with what a dry run on the API server returns, and lists **every**
difference with its place and the full old and new value:

```text
=== apps/v1 Deployment web
spec.template.spec.containers[0] (web).image
- "registry.example.internal/team/web:1.4.0"
+ "registry.example.internal/team/web:1.4.1"
spec.template.spec.containers[1, new] (side).image
+ "registry.example.internal/team/side:1.0.0"
=== rbac.authorization.k8s.io/v1 Role reader
rules[1].apiGroups
  [""]
rules[1].resources
  ["pods/exec"]
rules[1].verbs[1, new]
+ "create"
=== v1 ConfigMap web (new)
data["app.conf"], text from line 1
+ level=info
+ port=8080
```

- Each object stands there with the version of the API and its kind.
- Items of a list and lines of a text are numbered in the old version. If a list or a text gets longer
  or shorter, everything between its common beginning and end is listed as removed and new.
- An item of a list that gets another name, such as a variable or a container, is another thing. It is
  listed as removed and new with everything in it.
- If an item without a name changes, such as a rule of a Role, the lines without a sign show what stays the
  same in it, because its number alone does not say what it is about. If that looks like a credential, the
  page only says so.
- Invisible characters, those that turn the direction of writing, and more than three marks on one letter
  are shown as `[U+200B]`.
- Values are shown as they are, with account numbers and host names. Everywhere else (rows, reason,
  status, errors, and the audit file apart from its copy of the differences) the names in the policy stand
  for them, and something that is not in the policy is called `[other account]`, `[other registry]` or
  `[unknown cluster]`.

Only these are left out, and a manifest that sets one of them is refused. The page says so above the
list:

- `resourceVersion`, `uid`, `generation`, `creationTimestamp` and `managedFields` in the object's own
  `metadata`;
- the annotation `kubectl.kubernetes.io/last-applied-configuration` there, which kubectl writes itself
  with every apply;
- the `status` of a new object. A change of the status of an existing one is shown.

**Values that the API server makes up** differ from one dry run to the next. The page says
`(chosen by the API server)` for the cluster IP and node ports of a Service, the uid in the labels of a
new Job and the name of a Pod's token volume, unless the manifest or the live object has the value. A row
says how many there are. Other random values, such as those of a webhook in the cluster, are shown, and
the action then ends as `changed`.

**Each object is looked at alone.** If one object of a manifest changes what the server makes of a later
one, such as a LimitRange for new Pods, the page does not show that effect. An Event that is in the
manifest under both of its API groups is two objects on the page and one in the cluster.

**Credentials belong in Secret objects.** A manifest with a Secret object is refused. Everything else in the
differences, old values included, can be read by the requester before anybody approves anything, and by
everybody in the thread. A request for an allowed kind is enough for that. So a password in a ConfigMap, in
an environment variable or in a custom resource has to be moved to a Secret object, and not be trusted to
the next paragraph.

As an additional net passgate refuses a difference that looks like a credential, by its name or by its form,
and names only the object and the field. **It can miss some**: a password under a harmless name looks like any
other text. It also refuses too much, such as a harmless field with "token" in its name. A field `secret` or
`secrets` that only names a Secret object passes, but not in a file inside a ConfigMap, where the whole value
counts, wherever it goes on. What stays the same is not listed and does not stand in the way of other
changes. The names and forms are the lists at the top of
`crates/passgate-server/src/actions/credentials.rs`.

**Also refused before anybody is asked:**

- `binaryData`, and a change in a value over several lines that is too long to look through (16 KiB).
- A preview with more than 600 lines of 80 columns or 48 KiB, or one that needs a link of more than
  8,000 characters. It is never shortened. Split the request.

**Shown but not refused:** `hostPath` volumes, `privileged` containers, `hostNetwork`, added
capabilities, another `serviceAccountName`, the commands of containers. passgate has no opinion on
them. The person has to notice them in the list, or an admission policy in the cluster has to forbid
them, which is the better place.

**Images in custom resources.** `image_registries` is about the containers and image volumes of a Pod, wherever
its template is in an object. A custom resource can name an image in a field of its own, and passgate does
not know that it is one. The page shows it, and nothing checks its registry.

Taking a field out of a manifest does not always take it out of the cluster. A Deployment keeps its
service account when `serviceAccountName` is left out, for example, because Kubernetes stores it in a
second field as well. The page shows what the server would store, so it lists no change then.

| Request (a Deployment with 2 containers, 6 variables, probes and volumes) | Link |
|---|---|
| new image tag | about 950 characters |
| new tag, replicas and one variable | about 1,000 characters |
| the whole Deployment is new | about 2,650 characters |

## Setup

All of this is done by root on the passgate host, except the upload.

### 1. Programs

`aws` (version 2.22 or later), `crane` and `kubectl` must be files that only root can change, in
directories that only root can change. passgate checks this at the start for every directory and link on the
way, and from then on uses the place where the links end. It runs the programs without a shell, with a clean
environment and a time limit. The same check holds for the policy and the AWS configuration.

### 2. AWS profile

A file such as `/etc/passgate/aws-config`, owned by root:

```ini
[profile deploy]
sso_session = main
sso_account_id = 111122223333
sso_role_name = PassgateDeploy
region = us-east-1

[sso-session main]
sso_start_url = https://example.awsapps.com/start
sso_region = us-east-1
sso_registration_scopes = sso:account:access
```

Give that role only what the two actions need: push to the destination repositories, describe the
clusters, and access to the target namespaces. Turn on tag immutability in the registry as well.
passgate looks at the tag right before it writes, but only the registry can close the last moment.

### 3. Policy

`/etc/passgate/actions.json`, owned by root. Unknown fields and names that are there twice are errors.

```json
{
  "home": "/var/lib/passgate/actions",
  "audit_file": "/var/lib/passgate/actions-audit.jsonl",
  "programs": {
    "aws": "/usr/local/bin/aws",
    "crane": "/usr/local/bin/crane",
    "kubectl": "/usr/local/bin/kubectl"
  },
  "aws": {
    "profile": "deploy",
    "region": "us-east-1",
    "account_id": "111122223333",
    "config_file": "/etc/passgate/aws-config"
  },
  "registries": {
    "dev": "registry.example.internal",
    "main": "111122223333.dkr.ecr.us-east-1.amazonaws.com"
  },
  "image_copy": {
    "source_registry": "dev",
    "source_repository_prefixes": ["team/"],
    "destination_registry": "main",
    "destination_repository_prefixes": ["team/"],
    "tag_pattern": "[0-9]+\\.[0-9]+\\.[0-9]+(-rc[0-9]+)?"
  },
  "kube_apply": {
    "staging": {
      "cluster": "example-staging",
      "region": "us-east-1",
      "namespace": "web",
      "kinds": ["apps/v1/Deployment", "apps/v1/StatefulSet", "v1/Service", "v1/ConfigMap"],
      "image_registries": ["main"]
    }
  }
}
```

| Field | Meaning |
|---|---|
| `home` | HOME of the programs and the place of the AWS login. The `passgate` user writes here and nobody else reads it. |
| `audit_file` | One JSON line per event: who asked for what, the objects and the differences as the page showed them, which Passkey approved, the start and the end. Control characters and those that turn the direction of writing are written as `\u202e`. The differences hold values from the cluster, so treat the file like the cluster's configuration. May carry the append-only attribute (`chattr +a`). If it cannot be written, nothing is accepted and nothing runs. |
| `approval_window_secs` | How long a request waits, 60 to 86400. Default 43200 (12 hours). |
| `max_requests_per_hour` | Of one device, 1 to 60. Default 12. |
| `aws.account_id` | A login that leads to another account is dropped. The cluster has to be in it too. |
| `aws.idle_sign_out_secs` | 60 to 86400. Default 900. |
| `registries` | Registry hosts by the names that people see. Names are public, so choose harmless ones. |
| `image_copy` | Leave it out to turn the action off. Only the destination registry gets the AWS login, so a source elsewhere must be readable without one. A repository prefix is a path such as `team/`; it allows `team` and everything below it, and cannot be empty. |
| `tag_pattern` | A regular expression for the whole tag. |
| `kube_apply.<name>` | The name is what the page shows as the target. |
| `kinds` | Allowed kinds with a namespace and the one version of the API they are applied in: `v1/ConfigMap`, `apps/v1/Deployment`. See below. Secrets cannot be listed. An object without a namespace, such as a ClusterRole, is refused even if its kind is listed. |
| `image_registries` | Where containers may come from. Without it no manifest with containers passes. `docker.io` stands for images without a host. |
| `max_manifest_bytes` | Default 4 MiB. |
| `timeouts` | `command_secs` 120, `copy_secs` 1800, `rollout_secs` 600, `login_secs` 600. Each at most 86400. |

**Name the version in which the cluster stores a kind.** For a custom resource it is the one with
`storage: true` in its definition. An older version may not know all fields. An apply in that version then
takes the unknown ones away, and because the comparison is made in the same version, the page cannot show it.
passgate refuses every other version than the one in the policy, but it does not know which one the cluster
stores. After an upgrade of the cluster or of an operator, look at it again.

Think about what a kind allows before you list it. A Deployment can mount every Secret of its
namespace and use every service account in it, and a RoleBinding can give rights away. The page shows
such a change, but a tired person on a phone may miss it.

### 4. Server

Add to the command line of the service:

```text
--page-url https://approve.example.workers.dev
--actions-file /etc/passgate/actions.json
--state-file /var/lib/passgate/state.json
--public-base-url http://localhost:8787
```

- `--page-url` replaces the local approval page. It cannot be combined with `--public-listen` or
  `--enable-register`, and no public listener, domain or tunnel to this host is needed.
- The key that signs the links is made on the first start, beside the state file
  (`--page-key-file` moves it). Keep it apart from secrets that another account can decrypt.
- The control socket is `/run/passgate/control.sock`, so the unit needs
  `RuntimeDirectory=passgate`. With `ProtectSystem=strict` it also needs
  `ReadWritePaths=/var/lib/passgate`. Leave `KillMode` at its default, so that a stop ends running
  programs too.
- Outgoing connections go to AWS, the registries and the clusters. `HTTPS_PROXY`, `HTTP_PROXY` and
  `NO_PROXY` are passed on.
- Device ids are shown on the page. Choose neutral ones.

### 5. Page

```bash
passgate-server passkey page --out /root/approval-page
```

This writes a folder with `index.html` at the top and prints the SHA-256 of every file. The public
key and host name of this installation are in that folder and nowhere in this repository. The folder
is refused in a place that another account can change.

Copy the folder to your own computer, compare the hashes there (`shasum -a 256 -c`), and upload it as
static files, for example as static assets of a Worker. Check the result as well:

```bash
curl -s https://approve.example.workers.dev/ | shasum -a 256
```

- **The login of the page host must not be on a machine where agents run.** Whoever can change the
  page can show one thing and have another one approved.
- The security rules are in the page itself. `_headers` repeats them and adds some, for hosts that
  support that file.
- Passkeys work only under the exact host name of `--page-url`. Under another name the browser refuses
  them, and passgate refuses what was signed on a subdomain, such as a preview address.
- Opened without a link, it shows one neutral line.

### 6. Passkeys

```bash
passgate-server passkey add --label "phone"      # prints a link, valid for 15 minutes
passgate answer <code from the page>
passgate-server passkey list
passgate-server passkey confirm --label "phone" --fingerprint <the one the page shows>
```

Compare the fingerprint on the device itself. If it differs from `passkey list`, somebody else used
the link. The Passkey works only after `confirm`. Register at least two devices, or one Passkey that
is synced between them. Passkeys of the local `/approve` page do not count here.

### 7. Turn off approval by admin token

The admin token never approves an action. It can still approve leases, so once two Passkeys are
registered, add `--disable-admin-approve`. Leases are then approved on the same page. Revoking with
the admin token still works. `--lease-approval-window-secs` lets lease requests wait longer than five
minutes.

## Losing, replacing and moving

- **Remove a Passkey:** `passgate-server passkey remove --label "phone"`, as root on the passgate host.
  It works at once, also for the last one, and also for what this Passkey has approved and has not begun to
  run. After the last one nothing can be approved until another one is added.
- **Stolen phone:** a Passkey asks for the fingerprint, face or code of the phone, so the phone alone
  is not enough. Remove its Passkey anyway.
- **All Passkeys lost:** remove them and add a new one as in step 6. There is no other way in.
- **New page address:** Passkeys belong to the full host name. After a change of `--page-url`, write
  and upload the page again and register every Passkey again. The old ones are listed as made for the
  old address and can be removed.

## Threat model

passgate trusts root on its host, the AWS account, the page host's account, and the devices with the
Passkeys. It does not trust the account the agents run under, or anyone in the chat.

A taken-over agent account **cannot**

- get the AWS login, a registry password or a cluster token;
- approve or deny an action, with or without the admin token. For leases this holds only after
  `--disable-admin-approve`: until then the admin token approves them;
- change a request after the approval, or make one approval count twice;
- apply Secret objects, other kinds or versions, other namespaces or containers with images from other
  registries, or overwrite a tag;
- register, confirm or remove a Passkey, or change the policy;
- keep passgate signed in to AWS, or sign it out;
- have something approved that the page did not show, apart from these limits, which are described above:
  the short gap before an apply, a webhook that treats a dry run in another way, effects of one object on a
  later one in the same manifest, and a policy that names another version than the cluster stores.

It **can**

- ask for harmful things that the policy allows, with a convincing reason. The list of differences is
  what counts;
- read what a preview shows, without any approval. A request for an allowed kind reveals the current values
  of the fields it would change, and of the rest of a list item without a name. A credential outside a Secret
  object is among them if passgate does not recognise it. For one that it does recognise, the agent learns
  whether its guess is right, as often as it may send requests;
- hold back or delay links and codes, and deliver an approval as late as the request waits; use up its
  requests of an hour, or fill its 16 waiting requests;
- start logins that nobody asked for;
- leave an image without a tag in an allowed destination, by a copy that fails after its approval;
- post an AWS code of its own, or a link to a page that looks like yours. Open links only under your
  own address, and see the rule about login codes above;
- use every lease it holds. Actions do not change what leases allow.

Everyone in the thread can read the previews, and can open a login link and allow it with an own AWS
account. passgate drops a login to another account.

## Tests

`cargo test --workspace` needs `kubectl`, `crane` and `node` (22 or later) in `PATH`, or their paths in
`PASSGATE_TEST_KUBECTL`, `PASSGATE_TEST_CRANE` and `PASSGATE_TEST_NODE`. Missing tools fail the tests.
AWS is always a stub. The tests of the page alone are `node --test approval-page/test/page.test.mjs`.

Some tests run only when asked for (`cargo test -p passgate-server --test actions -- --ignored`):

- the page in a real browser with a virtual authenticator: `PASSGATE_TEST_CHROME`, and
  `PASSGATE_TEST_SCREENSHOTS` for a folder with pictures;
- `kube-apply` against a throwaway API server without controllers: `PASSGATE_TEST_APISERVER`,
  `PASSGATE_TEST_APISERVER_CA` and `PASSGATE_TEST_APISERVER_TOKEN`. They carry out the listed differences
  on the old objects and compare the result with the cluster, for known tricks and for
  `PASSGATE_TEST_STEPS` generated manifests (400).
