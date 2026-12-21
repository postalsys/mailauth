import { describe, it } from 'node:test';
import { Buffer } from 'node:buffer';
import { expect } from 'chai';

import { parseReceived, getClientAddress, getClientHelo } from '../src/parse-received.js';
import { authenticate } from '../src/mailauth.js';
import assertLinear from './helpers/assert-linear.js';
import { zoneResolver } from './helpers/dns-zone.js';

// Resource budgets for Received header fields. authenticate() parses every Received field of a
// message, also when trustReceived is off, and a sender controls all of them but the last one.
// A field is only limited by the size of the header, so each word or comment in it may only add
// a constant amount of work: folding a run of comments or words into the entry before it used
// to rebuild a growing string and delete an array entry for each one, quadratic in their number

const DATE = '; Mon, 1 Jan 2026 00:00:00 +0000';

const parse = (header: string) => {
    let res = parseReceived(header);
    expect(res).to.be.an('object');
    getClientAddress(res);
    getClientHelo(res);
};

describe('Received header fields with many words and comments', { timeout: 120 * 1000 }, () => {
    it('takes linear time in the number of comments after the from clause', async () => {
        await assertLinear(count => parse('Received: from a ' + '(x) '.repeat(count) + 'by b' + DATE), 20000);
    });

    it('takes linear time in the number of words in a clause', async () => {
        await assertLinear(count => parse('Received: from a by b with ESMTP ' + 'x y '.repeat(count) + DATE), 20000);
    });

    it('takes linear time in the number of words with comments', async () => {
        await assertLinear(count => parse('Received: from a by b ' + 'x (y) '.repeat(count) + DATE), 20000);
    });

    it('takes linear time in the number of address literals in a comment', async () => {
        // with trustReceived the client address is read from the from clause, where each
        // literal is checked for a "helo=" in front of it
        await assertLinear(count => parse('Received: from a (' + '[192.0.2.1] '.repeat(count) + ') by b' + DATE), 5000);
    });

    it('keeps the comments and words in order', () => {
        expect(parseReceived('Received: from a (b) (c) (d [192.0.2.1]) by e with ESMTP x y (z) w' + DATE)).to.deep.include({
            from: { value: 'a', comment: 'b c d [192.0.2.1]' },
            by: { value: 'e' },
            with: { value: 'ESMTP x y w', comment: 'z' }
        });
    });

    it('authenticates a message with many folded fields in linear time', async () => {
        // the shape of the report: folded fields of adjacent comments, every line below 998 octets
        let field = (count: number) => 'Received: from a' + '\r\n '.concat('(x) '.repeat(200)).repeat(count / 200) + 'by b' + DATE + '\r\n';
        let resolver = zoneResolver({});
        await assertLinear(
            count =>
                authenticate(Buffer.from(field(count).repeat(10) + 'From: a@example.com\r\n\r\nhi\r\n'), {
                    ip: '192.0.2.1',
                    helo: 'a',
                    sender: 'a@example.com',
                    mta: 'mx.example',
                    resolver
                }),
            4000
        );
    });
});
