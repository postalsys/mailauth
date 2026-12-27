import { describe, it } from 'node:test';
import { Buffer } from 'node:buffer';
import { expect } from 'chai';

import { authenticate } from '../src/mailauth.js';
import { toALabel } from '../src/tools.js';
import assertLinear from './helpers/assert-linear.js';
import { zoneResolver } from './helpers/dns-zone.js';

// Resource budgets for the domain names a sender puts into a message and its envelope. A run of
// combining marks takes quadratic time to normalize, so a label is only normalized when it is
// short enough to be one

// every name is NXDOMAIN
const resolver = zoneResolver({});

const marks = (count: number) => '\u0301\u0316'.repeat(count);
const signature = (tags: string) => `DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; s=s; h=from; bh=AAAA; b=BBBB; ${tags}\r\n`;

describe('Domain names with long runs of combining marks', { timeout: 120 * 1000 }, () => {
    const verify = (headers: string, domain = 'example.com') =>
        authenticate(Buffer.from(`${headers}Subject: x\r\n\r\nx\r\n`), {
            ip: '192.0.2.1',
            helo: domain,
            sender: `a@${domain}`,
            mta: 'mx.example.com',
            resolver
        });

    const cases: [string, (domain: string) => Promise<unknown>][] = [
        ['the From address', domain => verify(`From: <a@${domain}>\r\n`)],
        ['the d= tag', domain => verify(signature(`d=${domain}`) + 'From: a@example.com\r\n')],
        ['the i= tag', domain => verify(signature(`d=example.com; i=@${domain}`) + 'From: a@example.com\r\n')],
        ['the envelope', domain => verify('From: a@example.com\r\n', domain)]
    ];
    for (const [name, run] of cases) {
        it(`takes linear time for ${name}`, async () => {
            await assertLinear(count => run(`${marks(count)}.example`), 20000);
        });
    }

    it('converts the longest label there is, also when it is decomposed', () => {
        // U+1F82 is four characters in NFD
        for (const char of ['\u1f82', '\u00e9', '\uac01']) {
            let count = 1;
            while (toALabel(char.repeat(count + 1)).length <= 63) {
                count++;
            }
            const label = char.repeat(count);
            expect(toALabel(label)).to.match(/^xn--[a-z0-9-]+$/);
            expect(toALabel(label.normalize('NFD'))).to.equal(toALabel(label));
        }
    });
});
