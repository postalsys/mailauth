import { describe, it } from 'node:test';
import { expect } from 'chai';

import { spf } from '../../src/spf/index.js';
import macro from '../../src/spf/macro.js';
import assertLinear from '../helpers/assert-linear.js';
import { zoneResolver } from '../helpers/dns-zone.js';

// Resource budgets for SPF records. The sender picks the MAIL FROM domain, so it controls the
// record, and a TXT record holds up to 64 KB. The syntax of every term is checked before the record
// is evaluated, so one long term must only cost time linear in its length

const SIZE = 12000;

const evaluate = async (terms: string, strict: boolean) => {
    let result: any = await spf({
        sender: 'user@example.com',
        ip: '192.0.2.1',
        helo: 'mail.example.com',
        mta: 'mx.example.net',
        strict,
        resolver: zoneResolver({ 'example.com': { TXT: [[`v=spf1 ${terms}`]] } })
    });
    expect(result.status.result).to.equal('permerror');
};

const TERMS: Record<string, (count: number) => string> = {
    'an include target with a long invalid top label': count => `include:a.${'a'.repeat(count)}!`,
    'a redirect target with a long invalid top label': count => `redirect=a.${'a'.repeat(count)}!`,
    'unclosed macros in an include target': count => `include:${'%{'.repeat(count / 2)}`,
    'unclosed macros in an "a" target': count => `a:${'%{'.repeat(count / 2)}`,
    'unclosed macros in a modifier': count => `x=${'%{'.repeat(count / 2)}`,
    // valid syntax, the record redirects to itself until the lookup limit
    'a macro with many digits': count => `redirect=%{d${'1'.repeat(count)}}`
};

describe('SPF records with long terms', { timeout: 120 * 1000 }, () => {
    for (let strict of [false, true]) {
        for (let [name, build] of Object.entries(TERMS)) {
            it(`takes linear time for ${name} (${strict ? 'strict' : 'default'} mode)`, async () => {
                await assertLinear(count => evaluate(build(count), strict), SIZE);
            });
        }
    }

    it('expands a macro with very many digits in linear time', async () => {
        await assertLinear(count => {
            expect(macro(`%{d${'1'.repeat(count)}}`, { sender: 'user@example.com', ip: '192.0.2.1' })).to.equal('example.com');
        }, 40000);
    });
});
