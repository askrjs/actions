import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const workflowUrl = new URL("../.github/workflows/publish-package.yml", import.meta.url);

test("should ensure the publish workflow does not execute caller-selected commands", async () => {
  const workflow = await readFile(workflowUrl, "utf8");
  assert.doesNotMatch(workflow, /^\s+release-command:/m);
  assert.doesNotMatch(workflow, /run:\s*\$\{\{\s*inputs\./);
  assert.match(workflow, /name: Run complete release gate\n\s+run: npm run check/);
  assert.match(
    workflow,
    /name: Publish to npm\n\s+run: npm publish --provenance --access public/,
  );
  assert.doesNotMatch(workflow, /actions\/publish-package/);
});

test("should ensure write and OIDC permissions are isolated to the post-verification job", async () => {
  const workflow = await readFile(workflowUrl, "utf8");
  const verifyStart = workflow.indexOf("\n  verify:");
  const publishStart = workflow.indexOf("\n  publish:");
  assert.ok(verifyStart > 0 && publishStart > verifyStart);

  const verifyJob = workflow.slice(verifyStart, publishStart);
  const publishJob = workflow.slice(publishStart);
  assert.doesNotMatch(verifyJob, /contents:\s*write/);
  assert.doesNotMatch(verifyJob, /id-token:\s*write/);
  assert.match(publishJob, /needs: verify/);
  assert.match(publishJob, /environment:\s*npm/);
  assert.match(publishJob, /contents:\s*write/);
  assert.match(publishJob, /id-token:\s*write/);
});

test("should ensure browser release gates install every supported Playwright engine", async () => {
  const workflow = await readFile(workflowUrl, "utf8");
  const verifyStart = workflow.indexOf("\n  verify:");
  const publishStart = workflow.indexOf("\n  publish:");
  const verifyJob = workflow.slice(verifyStart, publishStart);
  const publishJob = workflow.slice(publishStart);
  const installCommand =
    /npx playwright install --with-deps chromium firefox webkit/;
  assert.match(verifyJob, installCommand);
  assert.match(publishJob, installCommand);
});


const verifiedWorkflowUrl = new URL("../.github/workflows/publish-verified-package.yml", import.meta.url);

test("should gate artifact preparation on completed main CI and isolate npm upload permissions", async () => {
  const workflow = await readFile(verifiedWorkflowUrl, "utf8");
  const [, prepare, publish] = workflow.split(/\n  (?:prepare|publish):/);
  assert.match(prepare, /actions: read/);
  assert.match(prepare, /actions\/require-main-ci@/);
  assert.ok(prepare.indexOf("Require green main CI") < prepare.indexOf("Install dependencies"));
  assert.doesNotMatch(prepare, /contents: write|id-token: write/);
  assert.doesNotMatch(workflow, /npm test|npm run check\b|playwright install|uses: .\/\.github\/workflows\/ci\.yml/);
  assert.match(publish, /needs: prepare/);
  assert.match(publish, /environment: npm/);
  assert.match(publish, /id-token: write/);
  assert.ok(publish.indexOf("Verify archive digest") < publish.indexOf("Create release tag"));
  assert.match(publish, /npm publish \.\/package\.tgz --ignore-scripts --provenance --access public/);
  assert.doesNotMatch(publish, /npm (?:ci|install|run|pack)\b/);
});

test("should route the verified archive to exactly one npm upload mode", async () => {
  const workflow = await readFile(verifiedWorkflowUrl, "utf8");
  assert.match(workflow, /NPM_PUBLISH_MODE: \$\{\{ vars\.NPM_PUBLISH_MODE \|\| 'direct' \}\}/);
  assert.match(workflow, /publish-mode: \$\{\{ steps\.publish-mode\.outputs\.mode \}\}/);
  assert.match(
    workflow,
    /- name: Publish verified archive to npm\n\s+if: needs\.prepare\.outputs\.publish-mode == 'direct'\n\s+working-directory: .*\/askr-release\n\s+run: npm publish \.\/package\.tgz --ignore-scripts --provenance --access public --registry=https:\/\/registry\.npmjs\.org/,
  );
  assert.match(
    workflow,
    /- name: Stage verified archive on npm\n\s+if: needs\.prepare\.outputs\.publish-mode == 'staged'\n\s+working-directory: .*\/askr-release\n\s+run: \|\n\s+npm stage publish \.\/package\.tgz --ignore-scripts --provenance --access public --registry=https:\/\/registry\.npmjs\.org/,
  );
  assert.ok(workflow.indexOf("Verify archive digest") < workflow.indexOf("Stage verified archive on npm"));
});

test("should reject invalid npm upload modes before the archive or tag is prepared", async (t) => {
  const workflow = await readFile(verifiedWorkflowUrl, "utf8");
  const step = workflow.match(/- name: Validate npm publish mode\n[\s\S]*?run: \|\n((?: {10}[^\n]*\n)+)/);
  assert.ok(step);
  const script = step[1].replace(/^ {10}/gm, "");
  const directory = await mkdtemp(join(tmpdir(), "askr-publish-mode-"));
  t.after(() => rm(directory, { recursive: true, force: true }));

  for (const mode of ["direct", "staged"]) {
    const output = join(directory, mode);
    const result = spawnSync("bash", ["-e", "-c", script], {
      env: { ...process.env, GITHUB_OUTPUT: output, NPM_PUBLISH_MODE: mode },
      encoding: "utf8",
    });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(await readFile(output, "utf8"), `mode=${mode}\n`);
  }

  const invalidOutput = join(directory, "invalid");
  const invalid = spawnSync("bash", ["-e", "-c", script], {
    env: { ...process.env, GITHUB_OUTPUT: invalidOutput, NPM_PUBLISH_MODE: "stage" },
    encoding: "utf8",
  });
  assert.equal(invalid.status, 1);
  assert.match(invalid.stderr, /Set the repository variable to direct or staged/);
  await assert.rejects(readFile(invalidOutput), { code: "ENOENT" });
  assert.ok(workflow.indexOf("Validate npm publish mode") < workflow.indexOf("Build and pack release archive"));
});
