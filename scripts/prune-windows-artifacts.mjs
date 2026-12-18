import { execFileSync } from 'node:child_process';

const [repo, tag, rawRun, ...flags] = process.argv.slice(2);
const runId = Number(rawRun);
if (!/^[\w.-]+\/[\w.-]+$/.test(repo || '') || !/^v\d+\.\d+\.\d+$/.test(tag || '') ||
    !Number.isSafeInteger(runId) || runId < 1 || flags.some(flag => flag !== '--apply')) {
  throw new Error('Usage: node scripts/prune-windows-artifacts.mjs owner/repo vX.Y.Z run-id [--apply]');
}

const root = 'repos/' + repo;
function api(route, extra = []) {
  const response = execFileSync('gh', ['api', root + route, ...extra], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
  return response.trim() ? JSON.parse(response) : null;
}

let release = api('/releases/latest');
const required = ['Duytai-Setup.exe', 'Duytai.exe', 'Duytai-Browser-Extension.zip', 'SHA256SUMS.txt'];
const hasValidDigest = asset => !asset.digest || /^sha256:[a-f0-9]{64}$/i.test(asset.digest);
if (release?.tag_name === tag && required.some(name => release.assets?.some(a => a.name === name && !a.digest))) {
  await new Promise(resolve => setTimeout(resolve, 3000));
  release = api('/releases/latest');
}
if (!release || release.tag_name !== tag || release.draft || release.prerelease ||
    !required.every(name => release.assets.some(asset =>
      asset.name === name && asset.state === 'uploaded' && asset.size > 0 && hasValidDigest(asset)))) {
  throw new Error('The latest stable release must have all verified Windows assets before cleaning old builds');
}

const current = api('/actions/runs/' + runId);
let tagSha = '';
try {
  tagSha = api('/commits/' + encodeURIComponent(tag))?.sha || '';
} catch {}
const runStartMs = Date.parse(current?.run_started_at || current?.created_at || '');
const clobberedInCurrentRun = Number.isFinite(runStartMs) && required.every(name => {
  const asset = release.assets.find(a => a.name === name);
  const updatedMs = Date.parse(asset?.updated_at || '');
  return Number.isFinite(updatedMs) && updatedMs >= runStartMs - 5000;
});
const commitMatches = current.head_sha === tagSha || release.target_commitish === current.head_sha || clobberedInCurrentRun;
if (!commitMatches || current.path !== '.github/workflows/release-all.yml' ||
    (current.status === 'completed' && current.conclusion !== 'success')) {
  throw new Error('The verified release must point to the commit built by the reference workflow');
}

const runs = api('/actions/workflows/' + current.workflow_id + '/runs?branch=main&status=completed&per_page=100', ['--paginate', '--slurp']);
const oldRuns = new Set(runs.flatMap(page => page.workflow_runs)
  .filter(run => run.id !== runId && run.run_number < current.run_number).map(run => run.id));
const artifacts = api('/actions/artifacts?name=Duytai-Windows&per_page=100', ['--paginate', '--slurp']);
const obsolete = artifacts.flatMap(page => page.artifacts).filter(artifact =>
  artifact.name === 'Duytai-Windows' && !artifact.expired && oldRuns.has(artifact.workflow_run?.id));

const apply = flags.includes('--apply');
console.log(JSON.stringify({ tag, currentRun: runId, oldWindowsArtifacts: obsolete.map(({ id, size_in_bytes, workflow_run }) =>
  ({ id, bytes: size_in_bytes, runId: workflow_run.id })), mode: apply ? 'apply' : 'dry-run' }, null, 2));
if (apply) {
  for (const artifact of obsolete) api('/actions/artifacts/' + artifact.id, ['--method', 'DELETE']);
  console.log('Removed ' + obsolete.length + ' obsolete Windows Actions artifacts.');
}
