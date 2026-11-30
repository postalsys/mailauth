/* eslint @typescript-eslint/no-unused-expressions:0 */
import { describe, it } from 'node:test';
import { Buffer } from 'node:buffer';
import crypto from 'node:crypto';
import { expect } from 'chai';

import { authenticate, dkimSign, dkimVerify, sealMessage } from '../../src/mailauth.js';
import { arc } from '../../src/arc/index.js';
import { zoneResolver } from '../helpers/dns-zone.js';
import { dkimTxtRecord, privateKey } from '../helpers/keys.js';
import { buildMessage } from '../helpers/message.js';
import { canonBodyRelaxed } from '../helpers/dkim-reference.js';

// Each verified DKIM-Signature keeps a canonicalized copy of the header fields it signs and
// may need a key lookup, so only the topmost `maxSignatures` (default 20) are verified

const message = buildMessage({ from: 'sender@example.com', to: 'rcpt@example.net' });
const body = message.subarray(message.indexOf('\r\n\r\n') + 4).toString();
const bodyHash = crypto.createHash('sha256').update(canonBodyRelaxed(body)).digest('base64');

const record = dkimTxtRecord('public-rsa.pem');
const zone = () =>
    zoneResolver({
        'test._domainkey.example.com': { TXT: [[record]] },
        'test._domainkey.sealer.example': { TXT: [[record]] },
        '_dmarc.example.com': { TXT: [['v=DMARC1; p=reject']] },
        'example.com': { A: ['192.0.2.1'] }
    });

const keyLookups = (resolver: ReturnType<typeof zoneResolver>) => resolver.calls.filter(call => call.name.includes('._domainkey.')).length;

// signatures that carry the real body hash but have no key, each with its own selector
const junkSignatures = (count: number, h = 'from') =>
    Array.from(
        { length: count },
        (_, i) => `DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=junk${i}; h=${h}; bh=${bodyHash}; b=AAAA\r\n`
    ).join('');

// the message with `count` junk signatures, below the `above` header fields and above `below`
const withJunk = (count: number, above?: Buffer, below?: Buffer) =>
    Buffer.concat([above || Buffer.alloc(0), Buffer.from(junkSignatures(count)), below || Buffer.alloc(0), message]);

const sign = async (input: Buffer) => {
    const { signatures } = await dkimSign(input, {
        signatureData: [{ signingDomain: 'example.com', selector: 'test', privateKey: privateKey('private-rsa.pem'), algorithm: 'rsa-sha256' }]
    });
    return Buffer.from(signatures);
};

const seal = async (input: Buffer, authResults: string) => {
    const sealHeaders = await sealMessage(input, {
        signingDomain: 'sealer.example',
        selector: 'test',
        privateKey: privateKey('private-rsa.pem'),
        algorithm: 'rsa-sha256',
        cv: 'none',
        i: 1,
        authResults
    });
    return Buffer.concat([sealHeaders, input]);
};

const summary = (count: number) => ({ result: 'neutral', comment: `too many signatures, ${count} not verified` });

describe('DKIM signature limit', () => {
    it('Should verify 20 signatures by default and report the rest in one result', async () => {
        const resolver = zone();
        const res = await dkimVerify(withJunk(25), { resolver });

        expect(res.results).to.have.lengthOf(21);
        expect(res.results.slice(0, 20).map(r => r.selector)).to.deep.equal(Array.from({ length: 20 }, (_, i) => `junk${i}`));
        expect(res.results[20].status).to.deep.include(summary(5));
        expect(res.results[20].info).to.equal('dkim=neutral (too many signatures, 5 not verified)');
        expect(res.results[20].signingDomain).to.be.undefined;
        expect(keyLookups(resolver)).to.equal(20);
    });

    it('Should not add a summary when the message has exactly the limit', async () => {
        const res = await dkimVerify(withJunk(20), { resolver: zone() });

        expect(res.results).to.have.lengthOf(20);
        expect(res.results.map(r => r.status.comment)).to.not.include(summary(0).comment);
    });

    it('Should use the maxSignatures option', async () => {
        const resolver = zone();
        const res = await dkimVerify(withJunk(5), { resolver, maxSignatures: 2 });

        expect(res.results).to.have.lengthOf(3);
        expect(res.results[2].status).to.deep.include(summary(3));
        expect(keyLookups(resolver)).to.equal(2);
    });

    for (const value of [0, -1, 1.5, NaN, Infinity, '5']) {
        it(`Should use the default limit for maxSignatures ${String(value)}`, async () => {
            const res = await dkimVerify(withJunk(25), { resolver: zone(), maxSignatures: value as number });

            expect(res.results).to.have.lengthOf(21);
            expect(res.results[20].status).to.deep.include(summary(5));
        });
    }

    it('Should verify a valid signature above the junk', async () => {
        const signed = await sign(message);
        const res = await dkimVerify(withJunk(30, signed), { resolver: zone() });

        expect(res.results).to.have.lengthOf(21);
        expect(res.results[0].selector).to.equal('test');
        expect(res.results[0].status.result).to.equal('pass');
        expect(res.results[20].status).to.deep.include(summary(11));
    });

    it('Should not verify a valid signature below the limit', async () => {
        const signed = await sign(message);
        const resolver = zone();
        const res = await dkimVerify(withJunk(20, undefined, signed), { resolver });

        expect(res.results.map(r => r.status.result)).to.not.include('pass');
        expect(res.results[20].status).to.deep.include(summary(1));
        expect(resolver.calls.map(call => call.name)).to.not.include('test._domainkey.example.com');
    });

    it('Should count signatures that can not be processed (strict)', async () => {
        const unknown = 'DKIM-Signature: v=1; a=foo-sha256; c=relaxed/relaxed; d=example.com; s=x; h=from; bh=AAAA; b=AAAA\r\n'.repeat(3);
        const res = await dkimVerify(Buffer.concat([Buffer.from(unknown + junkSignatures(2)), message]), { resolver: zone(), maxSignatures: 4, strict: true });

        expect(res.results).to.have.lengthOf(5);
        expect(res.results.slice(0, 3).map(r => r.status.comment)).to.deep.equal(['unknown algorithm', 'unknown algorithm', 'unknown algorithm']);
        expect(res.results[4].status).to.deep.include(summary(1));
    });

    it('Should always verify the newest ARC-Message-Signature', async () => {
        const resolver = zone();
        const res = await dkimVerify(await seal(withJunk(5), 'mx.sealer.example; dkim=none'), { resolver, maxSignatures: 1 });

        expect(res.results).to.have.lengthOf(2);
        expect(res.arc?.lastEntry?.messageSignature?.status.result).to.equal('pass');
        expect((await arc(res.arc!, { resolver })).status.result).to.equal('pass');
    });

    it('Should keep the limit in authenticate() and still evaluate DMARC', async () => {
        const signed = await sign(message);
        const res = await authenticate(withJunk(40, signed), {
            ip: '192.0.2.1',
            helo: 'mx.example.com',
            sender: 'sender@example.com',
            mta: 'mx.example.net',
            disableBimi: true,
            resolver: zone()
        });

        expect(res.dkim.results).to.have.lengthOf(21);
        expect(res.dkim.results[20].status).to.deep.include(summary(21));
        expect(res.dmarc && res.dmarc.status.result).to.equal('pass');
        expect(res.headers).to.include('dkim=neutral (too many signatures, 21 not verified)');
        expect((res.headers.match(/dkim=/g) || []).length).to.equal(21);
    });

    it('Should pass maxSignatures through authenticate()', async () => {
        const res = await authenticate(withJunk(5), {
            ip: '192.0.2.1',
            mta: 'mx.example.net',
            disableBimi: true,
            maxSignatures: 1,
            resolver: zone()
        });

        expect(res.dkim.results).to.have.lengthOf(2);
        expect(res.dkim.results[1].status).to.deep.include(summary(4));
    });

    it('Should keep memory bounded with many signatures over a large signed header', async () => {
        // 2,000 signatures that all sign a 256 KB header field used to keep a canonicalized
        // copy of it for every signature, over a gigabyte
        const pad = 'X-Pad: ' + ('a'.repeat(70) + '\r\n ').repeat(3700) + 'end\r\n';
        const input = Buffer.from(junkSignatures(2000, 'from:x-pad') + pad + message.toString());
        const resolver = zone();

        const before = process.memoryUsage().heapUsed;
        const res = await dkimVerify(input, { resolver });
        const grown = process.memoryUsage().heapUsed - before;

        expect(res.results).to.have.lengthOf(21);
        expect(keyLookups(resolver)).to.equal(20);
        expect(grown, `heap grew by ${Math.round(grown / 1048576)} MB`).to.be.below(200 * 1024 * 1024);
    });
});

describe('DKIM verification with arcOnly', () => {
    const sealed = async () => seal(Buffer.concat([await sign(message), message]), 'mx.sealer.example; dkim=pass header.d=example.com');

    it('Should verify the ARC-Message-Signature and no DKIM-Signature', async () => {
        const input = await sealed();

        const resolver = zone();
        const res = await dkimVerify(input, { resolver, arcOnly: true });

        expect(res.results).to.deep.equal([]);
        expect(resolver.calls.map(call => call.name)).to.deep.equal(['test._domainkey.sealer.example']);
        expect(res.arc?.lastEntry?.messageSignature?.status.result).to.equal('pass');
        // the From and Return-Path data are still collected
        expect(res.headerFrom).to.deep.equal(['sender@example.com']);
    });

    it('Should give arc() the same result as the full verification', async () => {
        const input = await sealed();

        const full = await dkimVerify(input, { resolver: zone() });
        const only = await dkimVerify(input, { resolver: zone(), arcOnly: true });

        expect(full.results[0].status.result).to.equal('pass');
        const fullArc = await arc(full.arc!, { resolver: zone() });
        const onlyArc = await arc(only.arc!, { resolver: zone() });
        expect(onlyArc.status.result).to.equal('pass');
        expect(onlyArc).to.deep.equal(fullArc);
    });

    it('Should report a broken ARC-Message-Signature as before', async () => {
        const input = Buffer.from((await sealed()).toString().replace('Subject: hello', 'Subject: changed'));

        const full = await dkimVerify(input, { resolver: zone() });
        const only = await dkimVerify(input, { resolver: zone(), arcOnly: true });

        expect(only.arc?.lastEntry?.messageSignature?.status.result).to.equal('fail');
        expect(await arc(only.arc!, { resolver: zone() })).to.deep.equal(await arc(full.arc!, { resolver: zone() }));
    });

    it('Should leave results empty for a message without signatures', async () => {
        const resolver = zone();
        const res = await dkimVerify(withJunk(30), { resolver, arcOnly: true });

        expect(res.results).to.deep.equal([]);
        expect(resolver.calls).to.deep.equal([]);
        expect(res.arc?.chain).to.equal(false);
    });

    it('Should not change authenticate()', async () => {
        const res = await authenticate(await sealed(), { ip: '192.0.2.1', mta: 'mx.example.net', disableBimi: true, resolver: zone() });

        expect(res.dkim.results[0].status.result).to.equal('pass');
        expect(res.arc && res.arc.status.result).to.equal('pass');
    });
});
