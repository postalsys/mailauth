// Guardrail for the workflow that builds and signs the release binaries, shared with EmailEngine.
//
// binaries.yml keeps two things apart: the jobs that run code from npm, and the jobs that hold the
// signing credentials. Nothing fails when a later edit merges the two, so it is checked here. The file
// is read as text: jobs are plain blocks at one fixed indentation.

import { spawnSync } from 'node:child_process';
import { strict as assert } from 'node:assert';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (...parts: string[]): string => fs.readFileSync(path.join(ROOT, ...parts), 'utf8').replace(/\r\n/g, '\n');
const workflow = read('.github', 'workflows', 'binaries.yml');

// The text of every job by its name, without the comment lines
function readJobs(text: string): Map<string, string> {
    const code = text
        .slice(text.indexOf('\njobs:\n'))
        .split('\n')
        .filter(line => !/^\s*#/.test(line))
        .join('\n');
    const parts = code.split(/^ {4}(\w+):$/m).slice(1);
    return new Map(Array.from({ length: parts.length / 2 }, (_, i) => [parts[i * 2] as string, parts[i * 2 + 1] as string]));
}

// What a job runs: its own text and the scripts of .github/release it calls
function commandsOf(job: string): string {
    return [job, ...[...job.matchAll(/\.github\/release\/[\w-]+\.sh/g)].map(match => read(match[0]))].join('\n');
}

const jobs = readJobs(workflow);
const names = [...jobs.keys()];
const jobText = (name: string): string => jobs.get(name) || '';
const withCredentials = names.filter(name => /secrets\.|id-token: write|environment:/.test(jobText(name)));

test('release signing workflow', async t => {
    await t.test('the jobs are the expected ones, and those with a credential run in the protected environment', () => {
        assert.deepEqual(names, ['source', 'build', 'sign_macos', 'sign_windows', 'boot_test', 'hashes', 'upload']);
        assert.deepEqual(withCredentials, ['sign_macos', 'sign_windows', 'hashes']);
        for (const name of withCredentials) {
            assert.match(jobText(name), /^ {8}environment: release-signing$/m, name);
            assert.match(jobText(name), /^ {8}runs-on: (ubuntu|macos|windows)-[\w.-]+$/m, name);
        }
    });

    await t.test('a job with a credential, or that can write to the repository, runs nothing from npm', () => {
        for (const name of [...withCredentials, 'upload']) {
            assert.doesNotMatch(commandsOf(jobText(name)), /\b(npm|yarn|pnpm) (ci|i|install|run|exec|publish)\b|\bnpx \S|\bpkg --|setup-node/, name);
        }
    });

    await t.test('only the upload job can write to the repository, and nothing is granted by default', () => {
        assert.match(workflow, /^permissions: \{\}$/m);
        assert.deepEqual(
            names.filter(name => /contents: write|packages: write|actions: write/.test(jobText(name))),
            ['upload']
        );
    });

    await t.test('no job restores a cache, and every action is pinned to a commit', () => {
        for (const name of names) {
            assert.doesNotMatch(jobText(name), /actions\/cache|^\s+cache: /m, name);
            if (/setup-node/.test(jobText(name))) {
                assert.match(jobText(name), /package-manager-cache: false/, name);
            }
        }
        for (const match of workflow.matchAll(/uses: (\S+)/g)) {
            assert.match(match[1] as string, /@[0-9a-f]{40}$/, match[1]);
        }
    });

    await t.test('a job that takes files from another one checks their digests before it uses them', () => {
        for (const name of names.filter(entry => /download-artifact/.test(jobText(entry)))) {
            const afterDownload = jobText(name).split('uses: actions/download-artifact').pop() || '';
            const check = afterDownload.search(/digests\.sh check|diff - <\(sort <<<"\$DIGESTS"\)/);
            assert.ok(check > 0, name);
            const use = afterDownload.search(/release\/(?!digests)[\w-]+\.sh|gh release|pwsh/);
            assert.ok(use > check, `${name} uses the files before the check`);
        }
        for (const name of names.filter(entry => /upload-artifact/.test(jobText(entry)))) {
            assert.match(jobText(name), /digests\.sh record/, name);
        }
        // Not what other jobs of a release run leave next to them
        assert.match(jobText('hashes'), /digests\.sh check artifacts\/source artifacts\/unsigned-\* artifacts\/signed-\*$/m);
    });

    await t.test('the bundler and everything under it comes from the lockfile', () => {
        const { dependencies } = JSON.parse(read('.github', 'release', 'pkg', 'package.json'));
        const { packages } = JSON.parse(read('.github', 'release', 'pkg', 'package-lock.json')) as {
            packages: Record<string, { version?: string; integrity?: string; resolved?: string }>;
        };
        assert.match(dependencies['@yao-pkg/pkg'], /^\d+\.\d+\.\d+$/);
        assert.equal(packages['node_modules/@yao-pkg/pkg']?.version, dependencies['@yao-pkg/pkg']);
        for (const [name, entry] of Object.entries(packages).filter(([key]) => key)) {
            assert.match(entry.integrity || '', /^sha512-/, name);
            assert.match(entry.resolved || '', /^https:\/\/registry\.npmjs\.org\//, name);
        }
        for (const file of ['.github/release/build-binary.sh', '.github/release/build-source.sh', '.github/workflows/binaries.yml']) {
            assert.doesNotMatch(read(file), /npm (install|i) (-g|--global)|PKG_VERSION/, file);
        }
    });

    await t.test('the binaries hold the versions of package-lock.json', () => {
        const { scripts } = JSON.parse(read('package.json'));
        assert.match(scripts['build-source'], /npm ci --omit=dev --ignore-scripts$/);
        for (const name of ['build-source', 'build-dist', 'build-dist-fast']) {
            assert.doesNotMatch(scripts[name], /package-lock\.json|npm (install|i)\b/, name);
        }
    });
});

const hasBash = process.platform !== 'win32' && spawnSync('bash', ['-c', 'true']).status === 0;

test('digests.sh', { skip: hasBash ? false : 'bash is not available' }, async t => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'release-digests-'));
    t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
    fs.mkdirSync(path.join(dir, 'out', 'nested'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'out', 'app one.tar.gz'), 'a');
    fs.writeFileSync(path.join(dir, 'out', 'nested', 'version.txt'), 'b');
    const outputFile = path.join(dir, 'output');
    const run = (args: string[], env: Record<string, string> = {}) =>
        spawnSync('bash', [path.join(ROOT, '.github', 'release', 'digests.sh'), ...args], {
            cwd: dir,
            encoding: 'utf8',
            env: { PATH: process.env.PATH, GITHUB_OUTPUT: outputFile, ...env }
        });

    const recorded = run(['record', 'linux-x64', 'out']);
    assert.equal(recorded.status, 0, recorded.stderr);
    const DIGESTS = recorded.stdout;
    assert.equal(fs.readFileSync(outputFile, 'utf8'), `linux-x64<<DIGESTS_END\n${DIGESTS}DIGESTS_END\n`);

    await t.test('the recorded files pass, among others', () => {
        const checked = run(['check', 'out'], { DIGESTS: `\n${'0'.repeat(64)}  other\n${DIGESTS}\n` });
        assert.equal(checked.status, 0, checked.stdout);
    });

    await t.test('a missing list, an empty directory, a changed and an added file do not', () => {
        assert.notEqual(run(['check', 'out']).status, 0);
        fs.mkdirSync(path.join(dir, 'empty'));
        assert.notEqual(run(['check', 'empty'], { DIGESTS }).status, 0);
        fs.writeFileSync(path.join(dir, 'out', 'extra'), 'a');
        const added = run(['check', 'out'], { DIGESTS });
        assert.notEqual(added.status, 0);
        assert.match(added.stdout, /extra/);
        fs.rmSync(path.join(dir, 'out', 'extra'));
        fs.writeFileSync(path.join(dir, 'out', 'app one.tar.gz'), 'changed');
        assert.notEqual(run(['check', 'out'], { DIGESTS }).status, 0);
    });
});
