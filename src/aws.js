// Thin wrapper around the AWS CLI so the tool needs no npm dependencies and
// uses whatever credentials/SSO you already have. Every call is read-only.

import { execFile } from 'node:child_process';

export class AwsError extends Error {
  constructor(message, { code, command } = {}) {
    super(message);
    this.code = code;
    this.command = command;
  }
}

/**
 * Returns aws(args, { region }) -> parsed JSON.
 * args excludes "aws"; --output/--region/--profile are added here.
 */
export function cliRunner({ profile, region, cliPath = 'aws' } = {}) {
  return function aws(args, { region: regionOverride } = {}) {
    const full = [...args, '--output', 'json', '--no-cli-pager'];
    const r = regionOverride ?? region;
    if (r) full.push('--region', r);
    if (profile) full.push('--profile', profile);
    return new Promise((resolve, reject) => {
      execFile(cliPath, full, { maxBuffer: 256 * 1024 * 1024, env: { ...process.env, AWS_PAGER: '' } }, (err, stdout, stderr) => {
        if (err) {
          const msg = String(stderr || err.message).trim();
          const code = /AccessDenied|UnauthorizedOperation|not authorized/i.test(msg)
            ? 'AccessDenied'
            : /ExpiredToken|Token has expired|SSO session/i.test(msg)
              ? 'ExpiredCredentials'
              : err.code === 'ENOENT'
                ? 'NoCli'
                : 'CliError';
          return reject(new AwsError(msg.split('\n').slice(-1)[0] || msg, { code, command: args.slice(0, 2).join(' ') }));
        }
        try {
          resolve(stdout.trim() ? JSON.parse(stdout) : {});
        } catch (e) {
          reject(new AwsError(`Could not parse CLI output: ${e.message}`, { code: 'ParseError', command: args.slice(0, 2).join(' ') }));
        }
      });
    });
  };
}

/** For WAFv2 list calls, which the CLI does not auto-paginate. */
export async function listAllWafv2(aws, args, key, opts) {
  const out = [];
  let marker;
  for (let page = 0; page < 100; page++) {
    const res = await aws([...args, '--limit', '100', ...(marker ? ['--next-marker', marker] : [])], opts);
    out.push(...(res[key] ?? []));
    marker = res.NextMarker;
    if (!marker) break;
  }
  return out;
}
