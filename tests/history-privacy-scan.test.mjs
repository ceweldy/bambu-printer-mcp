import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const scanner = path.join(root, "scripts", "history-privacy-scan.mjs");
const syntheticPrivateDomain = ["example", "invalid"].join(".");
const syntheticPrivateEmail = (localPart) => `${localPart}@${syntheticPrivateDomain}`;

function git(repository, args, env = {}) {
  return execFileSync("git", args, {
    cwd: repository,
    encoding: "utf8",
    env: { ...process.env, ...env },
  }).trim();
}

function commit(repository, file, contents, authorEmail, committerEmail) {
  writeFileSync(path.join(repository, file), contents);
  git(repository, ["add", file]);
  git(repository, ["commit", "-m", `synthetic ${file}`], {
    GIT_AUTHOR_NAME: "Synthetic Author",
    GIT_AUTHOR_EMAIL: authorEmail,
    GIT_COMMITTER_NAME: "Synthetic Committer",
    GIT_COMMITTER_EMAIL: committerEmail,
  });
  return git(repository, ["rev-parse", "HEAD"]);
}

function scan(repository, args = [], extraEnv = {}) {
  return spawnSync(
    process.execPath,
    [path.join(repository, "scripts", "history-privacy-scan.mjs"), ...args],
    {
      cwd: repository,
      encoding: "utf8",
      env: { ...process.env, CI: "true", PRIVACY_SCAN_SHOW_PATHS: "1", ...extraEnv },
    },
  );
}

test("privacy CI checks the full PR ancestry and all reachable content", () => {
  const repository = mkdtempSync(path.join(os.tmpdir(), "bambu-history-scan-"));
  try {
    git(repository, ["init", "-b", "main"]);
    mkdirSync(path.join(repository, "scripts"));
    copyFileSync(scanner, path.join(repository, "scripts", "history-privacy-scan.mjs"));
    const allowed = "noreply@github.com";
    const common = commit(repository, "base", "shared", allowed, allowed);
    commit(repository, "target", "updated base", allowed, allowed);
    git(repository, ["switch", "-qc", "pr", common]);
    const head = commit(repository, "work", "new work", allowed, allowed);
    const fromHead = scan(repository, ["--ci"], { PRIVACY_SCAN_HEAD: head });
    assert.equal(fromHead.status, 0, fromHead.stderr);
    assert.match(fromHead.stdout, /passed for 2 commits .*across 3 reachable commits/);

    // A provider creates a merge commit with an identity outside the PR.
    git(repository, ["merge", "--no-ff", "-m", "test merge", "main"], {
      GIT_AUTHOR_NAME: "Synthetic Author",
      GIT_AUTHOR_EMAIL: syntheticPrivateEmail("author"),
      GIT_COMMITTER_NAME: "Synthetic Committer",
      GIT_COMMITTER_EMAIL: syntheticPrivateEmail("committer"),
    });
    const merge = git(repository, ["rev-parse", "HEAD"]);
    const pr = scan(repository, ["--ci"], { PRIVACY_SCAN_HEAD: head });
    assert.equal(pr.status, 0, pr.stderr);
    assert.match(pr.stdout, /passed for 2 commits .*across 4 reachable commits/);

    commit(repository, "tip", "clean tip", allowed, allowed);
    const push = scan(repository, ["--ci"]);
    assert.equal(push.status, 1);
    assert.match(push.stderr, /private author email metadata/);
    assert.match(push.stderr, /private committer email metadata/);
    assert.equal(push.stderr.includes(merge.slice(0, 12)), false);
    assert.equal(push.stderr.includes(syntheticPrivateDomain), false);

    const strict = scan(repository, ["--all"], { CI: "", PRIVACY_SCAN_HEAD: head });
    assert.equal(strict.status, 1);
    assert.equal(strict.stderr.split(merge.slice(0, 12)).length - 1, 2);
    assert.equal(strict.stderr.includes(syntheticPrivateDomain), false);

    for (const revision of ["", "main", "f".repeat(40), "0".repeat(40)]) {
      const bad = scan(repository, ["--ci"], { PRIVACY_SCAN_HEAD: revision });
      assert.equal(bad.status, 1);
      assert.match(bad.stderr, /configuration error/);
    }

    // Content remains in scope even when absent from the PR head and working tree.
    commit(repository, ".env.demo", syntheticPrivateEmail("deleted"), allowed, allowed);
    git(repository, ["switch", "-q", "main"]);
    const unrelated = scan(repository, ["--ci"], { PRIVACY_SCAN_HEAD: head });
    assert.equal(unrelated.status, 1);
    assert.match(unrelated.stderr, /checked-out history/);
    const content = scan(repository, ["--ci"]);
    assert.equal(content.status, 1);
    assert.match(content.stderr, /credential or capture filename/);
    assert.match(content.stderr, /private email address/);
    assert.equal(content.stderr.includes(syntheticPrivateDomain), false);

    writeFileSync(path.join(repository, ".git", "shallow"), common + "\n");
    for (const mode of ["--ci", "--all"]) {
      const shallow = scan(repository, [mode]);
      assert.equal(shallow.status, 1);
      assert.match(shallow.stderr, /complete, non-shallow checkout/);
    }
  } finally {
    rmSync(repository, { recursive: true, force: true });
  }
});
