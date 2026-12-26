/* eslint @typescript-eslint/no-unused-expressions:0 */
import { describe, it } from 'node:test';
import { expect, config } from 'chai';
import { Buffer } from 'node:buffer';
import libmime from 'libmime';
import { authenticate, dkimSign, dkimVerify, sealMessage } from '../../src/mailauth.js';
import { parseHeaders } from '../../src/tools.js';
import { zoneResolver } from '../helpers/dns-zone.js';
import { dkimTxtRecord, privateKey } from '../helpers/keys.js';

config.includeStack = true;

// Where mailauth and the parser that later reads the message disagree about the shape of
// the header block, a signature can be made to cover something other than what a person
// ends up seeing. Every case here has to resolve the same way: not as a pass.

describe('DKIM header smuggling Tests', () => {
    const resolver = zoneResolver({
        'test._domainkey.example.com': { TXT: [[dkimTxtRecord('public-rsa.pem')]] },
        '_dmarc.example.com': { TXT: [['v=DMARC1; p=reject']] },
        'example.com': { A: ['192.0.2.1'] }
    });

    const signOptions = {
        signatureData: [{ signingDomain: 'example.com', selector: 'test', privateKey: privateKey('private-rsa.pem'), algorithm: 'rsa-sha256' }]
    };

    describe('A line an MUA appends to the header above it', () => {
        const message = 'From: real@example.com\r\nSubject: hello\r\n\r\nbody\r\n';

        // Some mail readers treat these whitespace characters as continuations. Keeping
        // them in the signed value prevents a forged line from passing verification.
        // A test on the leading byte alone catches only the first three of these.
        for (const bytes of [
            '\x0b', // vertical tab
            '\x0c', // form feed
            '\r', // a carriage return left by a lone <LF> line ending
            '\xa0', // latin1 NBSP
            '\xc2\xa0', // UTF-8 NBSP
            '\xe3\x80\x80', // UTF-8 ideographic space
            '\xe2\x80\xa8', // UTF-8 line separator
            '\xe2\x81\x9f' // UTF-8 medium mathematical space
        ]) {
            it(`Should not verify content appended after a signed header with ${JSON.stringify(bytes)}`, async () => {
                const { signatures } = await dkimSign(Buffer.from(message), signOptions);
                const tampered = (signatures + message).replace('From: real@example.com\r\n', `From: real@example.com\r\n${bytes}, evil@attacker.test\r\n`);

                const result = await dkimVerify(Buffer.from(tampered, 'binary'), { resolver });
                expect(result.results).to.have.lengthOf(1);
                expect(result.results[0].status.result).to.equal('fail');
            });
        }

        it('Should keep a non-ASCII line inside the signed header value', async () => {
            // the byte class this used to test only ever saw the first byte, so a UTF-8
            // spelling of the same character walked straight past it
            const tampered = message.replace('From: real@example.com\r\n', 'From: real@example.com\r\n\xc2\xa0, evil@attacker.test\r\n');
            const parsed = parseHeaders(Buffer.from(tampered.split('\r\n\r\n')[0], 'binary')).parsed;

            expect(parsed.map((row: any) => row.key)).to.deep.equal(['from', 'subject']);
            expect(parsed[0].line.toString('binary')).to.include('evil@attacker.test');
        });

        it('Should read a folded From the same way libmime does', async () => {
            const { signatures } = await dkimSign(Buffer.from(message), signOptions);
            const tampered = (signatures + message).replace('From: real@example.com\r\n', 'From: real@example.com\r\n , evil@attacker.test\r\n');
            const decoded = (libmime as any).decodeHeaders(tampered.split('\r\n\r\n')[0]);

            expect(decoded.from[0]).to.include('evil@attacker.test');

            const result = await authenticate(Buffer.from(tampered, 'binary'), {
                ip: '198.51.100.7',
                helo: 'mail.attacker.test',
                mta: 'mx.test',
                sender: 'nobody@attacker.test',
                resolver
            });

            expect(result.dkim.headers!.parsed.map((row: any) => row.key)).to.deep.equal(['dkim-signature', 'from', 'subject']);
            expect(result.dkim.headers!.parsed[1].line.toString('binary')).to.include('evil@attacker.test');
            expect(result.dkim.results[0].status.result).to.equal('fail');
        });
    });

    describe('A signed line that is broken in two', () => {
        // many parsers end the header value at a line break that is not a fold, so the two
        // halves must not be joined back into the value that was signed
        const message = 'From: billing@bank.test.example.com\r\nSubject: hello\r\n\r\nbody\r\n';
        const breakLine = (str: string, after: string, lineBreak: string) => {
            expect(str).to.include(after);
            return str.replace(after, () => after + lineBreak);
        };
        const verify = (input: string, strict: boolean) =>
            authenticate(Buffer.from(input), {
                ip: '198.51.100.7',
                helo: 'mail.attacker.test',
                mta: 'mx.test',
                sender: 'nobody@attacker.test',
                resolver,
                strict
            }) as Promise<any>;

        for (const strict of [false, true]) {
            const mode = strict ? 'strict' : 'default';

            for (const canonicalization of ['relaxed/relaxed', 'simple/simple']) {
                it(`Should fail DKIM and DMARC for ${canonicalization} (${mode} mode)`, async () => {
                    const { signatures } = await dkimSign(message, { ...signOptions, canonicalization });
                    const signed = signatures + message;
                    const intact = await verify(signed, strict);
                    expect(intact.dkim.results[0].status.result).to.equal('pass');
                    expect(intact.dmarc.status.result).to.equal('pass');

                    for (const lineBreak of ['\r\n', '\n']) {
                        const result = await verify(breakLine(signed, 'billing@bank.test', lineBreak), strict);
                        expect(result.dkim.results[0].status.result).to.equal('fail');
                        expect(result.dmarc.status.result).to.equal('fail');
                    }

                    // the DKIM-Signature field itself, also inside the b= value that is not hashed
                    for (const after of [' d=exam', ' b=']) {
                        const result = await verify(breakLine(signed, after, '\r\n'), strict);
                        expect(result.dkim.results.map((entry: any) => entry.status.result)).to.not.include('pass');
                    }

                    // a fold is still only a fold
                    const folded = await verify(signed.replace('Subject: ', 'Subject:\r\n '), strict);
                    expect(folded.dkim.results[0].status.result).to.equal(canonicalization === 'relaxed/relaxed' ? 'pass' : 'fail');
                });
            }

            it(`Should fail ARC (${mode} mode)`, async () => {
                const seal = await sealMessage(message, {
                    signingDomain: 'example.com',
                    selector: 'test',
                    privateKey: privateKey('private-rsa.pem'),
                    authResults: 'mx.example.com; dmarc=pass header.from=bank.test.example.com',
                    cv: 'none'
                } as any);
                const sealed = seal.toString() + message;
                expect((await verify(sealed, strict)).arc.status.result).to.equal('pass');

                for (const after of ['billing@bank.test', 'header.from=bank.test']) {
                    const result = await verify(breakLine(sealed, after, '\r\n'), strict);
                    expect(result.arc.status.result).to.equal('fail');
                }
            });
        }
    });

    describe('A header whose colon sits on a folded continuation line', () => {
        // every MUA unfolds this and shows a From, so DMARC has to find one too
        const message = 'From\r\n : boss@example.com\r\nSubject: t\r\n\r\nbody\r\n';

        it('Should apply the DMARC policy of the domain in the folded From', async () => {
            const result = await authenticate(Buffer.from(message), {
                ip: '198.51.100.7',
                helo: 'mail.attacker.test',
                mta: 'mx.test',
                sender: 'nobody@attacker.test',
                resolver
            });

            expect((result.dmarc as any).status.result).to.equal('fail');
            expect((result.dmarc as any).domain).to.equal('example.com');
            expect(result.headers).to.include('dmarc=fail');
        });

        it('Should sign the folded From rather than leaving it out of h=', async () => {
            const { signatures } = await dkimSign(Buffer.from(message), signOptions);

            // the fold CRLF used to end up inside the key, and the header was then left
            // out of h= entirely, which RFC 6376 section 5.4 forbids
            expect(signatures.replace(/\r\n /g, '')).to.include('h=Subject: From;');

            const result = await dkimVerify(Buffer.from(signatures + message), { resolver });
            expect(result.results[0].status.result).to.equal('pass');
        });
    });
});
