import { constants } from 'node:fs';
import { lstat, mkdir, open } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { check, SigningError } from './validation.mjs';

export async function readText(path, limit, secret = false) {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await file.stat();
    check(stat.isFile() && stat.size <= limit && stat.size > 0, 'invalid_file');
    if (secret) check(stat.uid === process.geteuid() && !(stat.mode & 0o077), 'insecure_secret');
    const bytes = Buffer.alloc(limit + 1);
    let used = 0;
    while (used <= limit) {
      const { bytesRead } = await file.read(bytes, used, bytes.length - used);
      if (bytesRead === 0) break;
      used += bytesRead;
    }
    check(used === stat.size, 'invalid_file');
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, used)).replace(/\r?\n$/, '');
  } finally {
    await file.close();
  }
}

export async function checkDirectory(path, privateMode = true) {
  const stat = await lstat(path);
  check(stat.isDirectory() && stat.uid === process.geteuid() && !(stat.mode & (privateMode ? 0o077 : 0o022)),
    'insecure_directory');
}

async function syncDirectory(directory) {
  const dir = await open(directory, constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try {
    await dir.sync();
  } finally {
    await dir.close();
  }
}

async function makeDirectory(parent, name) {
  const path = join(parent, name);
  try {
    await mkdir(path, { mode: 0o700 });
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
  }
  await checkDirectory(path);
  await syncDirectory(parent);
  return path;
}

// JVM, Node.js and Rust share one per-tenant, create-only journal. Never
// delete an entry on failure: the remote signer may have seen the request.
export async function journal(directory, requestId) {
  const state = await makeDirectory(directory, 'state');
  const sandbox = await makeDirectory(state, 'sandbox');
  const marker = join(sandbox, createHash('sha256').update(requestId).digest('hex') + '.attempt');
  const duplicate = new SigningError('already_attempted');
  const existing = await lstat(marker).catch(error => {
    if (error.code !== 'ENOENT') throw error;
  });
  if (existing) throw duplicate;
  return async function record() {
    const file = await open(marker, 'wx', 0o600).catch(error => {
      if (error.code === 'EEXIST') throw duplicate;
      throw error;
    });
    try {
      await file.writeFile(requestId);
      await file.sync();
    } finally {
      await file.close();
    }
    await syncDirectory(sandbox);
  };
}
