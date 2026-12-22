# CI runner boxes

For whoever changes the EC2 runner setup. Covers the launch template and
how to re-run CI on these boxes; the scripts explain themselves in their
headers.

- `launch.sh` (called by `ci.yml` and `bench.yml`) starts one box per job
  from launch template `trueroot-ci-kvm` (ca-central-1). It uses the
  template's default version. The template id, the subnets and the AWS
  account id are repo secrets (`RUNNER_LAUNCH_TEMPLATE`, `RUNNER_SUBNETS`,
  space-separated, and `AWS_ACCOUNT_ID`), not in this repository.
- `reclaimed.sh` (called by `ci-reclaimed.yml` when a `ci` run fails)
  decides whether the run failed only because AWS reclaimed its spot boxes.
  If so, that workflow starts on-demand boxes for the lost jobs and re-runs
  them, once. Not covered: `bench.yml`, and a box lost before its job
  started (a vm box waiting for `build`): that job stays queued, so the run
  never ends. Cancel it and start a fresh run.
- `user-data.sh` is what each box runs on first boot.
- `launch-template.json` is the `LaunchTemplateData` of the default
  version, copied from AWS with the security group id replaced by
  `sg-REDACTED`. The template is managed by hand (`managed-by=manual`), so
  this file is the record, not the source: change AWS first, then copy the
  result here.

## Versions

| Version | Change | Why |
|---|---|---|
| 3 | c8i.8xlarge, nested virtualization, gp3 100 GB root with no throughput or IOPS set, so gp3's baseline 125 MB/s and 3000 IOPS | |
| 4 (default) | Root volume 1000 MB/s and 4000 IOPS | The vm jobs' Lima creates were disk-bound: 12 creates took 74 s on v3 and 11 s on v4 (run 48241718918, attempt 1 vs 2). |

## Commands

Set `AWS_PROFILE` to an admin profile for the CI account, `LT` to the
launch template id and `SG` to its security group id first.

Check that this file matches the live default version (no output means no
drift):

```sh
diff <(jq -S . .github/aws-runner/launch-template.json) \
  <(aws ec2 describe-launch-template-versions --region ca-central-1 \
      --launch-template-id "$LT" --versions '$Default' \
      --query 'LaunchTemplateVersions[0].LaunchTemplateData' --output json \
    | jq -S '.SecurityGroupIds = ["sg-REDACTED"]')
```

Publish an edited file as a new version, then make it the default:

```sh
aws ec2 create-launch-template-version --region ca-central-1 \
  --launch-template-id "$LT" --version-description '<what changed>' \
  --launch-template-data "$(jq -c --arg sg "$SG" '.SecurityGroupIds = [$sg]' \
    .github/aws-runner/launch-template.json)"
aws ec2 modify-launch-template --region ca-central-1 \
  --launch-template-id "$LT" --default-version <new version>
```

Roll back the disk change:

```sh
aws ec2 modify-launch-template --region ca-central-1 \
  --launch-template-id "$LT" --default-version 3
```

## Re-running CI

Never use `gh run rerun --failed` (or "Re-run failed jobs") on `ci.yml`
by hand: the VM jobs hang. A re-run does not run `launch` again, so the jobs wait
for the first attempt's single-use runners, whose boxes are gone.
(`ci-reclaimed.yml` can, because it first starts new boxes under the old
labels.) Start a fresh run instead:

```sh
gh workflow run ci --ref <branch>
```

A dispatch runs the nightly set: every vm leg and `dist`, plus `nixos`
when the `scenarios` input is empty. The `ci.yml` concurrency group is the
event name plus the PR number or ref, with `cancel-in-progress`, so a
second dispatch on the same ref cancels the first; it does not cancel the
ref's push or PR run.
