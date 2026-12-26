import { describe, it } from 'node:test';
import { expect } from 'chai';

import { authenticate, dkimVerify } from '../src/mailauth.js';
import { zoneResolver } from './helpers/dns-zone.js';

// Without a sender option the envelope sender is read from the Return-Path header field. Header
// fields are prepended in transit, so only the topmost one can be from the receiving server

const resolver = zoneResolver({
    'bank.example': { TXT: [['v=spf1 ip4:203.0.113.0/24 -all']] },
    'tenant.example': { TXT: [['v=spf1 ip4:203.0.113.0/24 -all']] },
    '_dmarc.bank.example': { TXT: [['v=DMARC1; p=reject']] }
});

const RECEIVED = 'Received: from esp.example (esp.example [203.0.113.10]) by mx.example with ESMTP; Mon, 1 Jan 2026 00:00:00 +0000\r\n';
const MESSAGE = 'Return-Path: <ceo@bank.example>\r\nFrom: ceo@bank.example\r\nSubject: test\r\n\r\nbody\r\n';

const verify = (message: string, sender?: string) => authenticate(message, { trustReceived: true, mta: 'mx.example', sender, resolver }) as Promise<any>;

describe('Envelope sender from Return-Path', () => {
    it('uses the topmost header field, not one the author added', async () => {
        const message = 'Return-Path: <bounce@tenant.example>\r\n' + RECEIVED + MESSAGE;
        expect((await dkimVerify(message, { resolver })).envelopeFrom).to.equal('bounce@tenant.example');

        const result = await verify(message);
        expect(result.spf.domain).to.equal('tenant.example');
        expect(result.spf.status.result).to.equal('pass');
        expect(result.dmarc.status.result).to.equal('fail');
    });

    it('does not fall back to an older header field when the topmost is a null path', async () => {
        const message = 'Return-Path: <>\r\n' + RECEIVED + MESSAGE;
        expect((await dkimVerify(message, { resolver })).envelopeFrom).to.equal(false);

        const result = await verify(message);
        expect(result.spf.domain).to.not.equal('bank.example');
        expect(result.dmarc.status.result).to.equal('fail');
    });

    it('prefers the sender option', async () => {
        const result = await verify('Return-Path: <ceo@bank.example>\r\n' + RECEIVED + MESSAGE, 'bounce@tenant.example');
        expect(result.spf.domain).to.equal('tenant.example');
        expect(result.dmarc.status.result).to.equal('fail');
    });
});
