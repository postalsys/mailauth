import os from 'node:os';
import { parseIp } from './syntax.js';
import type { MacroValues, SPFError } from './spf-verify.js';

// RFC 3986 unreserved = ALPHA / DIGIT / "-" / "." / "_" / "~"
const urlEscape = (value: string): string =>
    Array.from(Buffer.from(value, 'utf-8'))
        .map(byte => {
            let chr = String.fromCharCode(byte);
            if (/^[A-Za-z0-9\-._~]$/.test(chr)) {
                return chr;
            }
            return `%${byte.toString(16).toUpperCase().padStart(2, '0')}`;
        })
        .join('');

// RFC 7208 section 7.1: the macro-expands that stand for a fixed string
const ESCAPES: Record<string, string> = { '%%': '%', '%_': ' ', '%-': '%20' };

// delimiter = "." / "-" / "+" / "," / "/" / "_" / "="
const DELIMITERS = ['.', '-', '+', ',', '/', '_', '='];

// Applies what follows the letter of a macro: transformers = *DIGIT [ "r" ], then *delimiter. ABNF
// literals are case-insensitive, so "R" is the same as "r"
const transform = (value: string, spec: string): string => {
    let [, digits, reverse, rest] = spec.match(/^([0-9]*)(r?)(.*)$/is)!;
    let nr = Number(digits);
    // the default delimiter is the dot
    let delimiters = DELIMITERS.filter(char => rest.includes(char)).join('') || '.';

    if (!reverse && !nr && delimiters === '.') {
        return value;
    }

    // every delimiter is escaped, an unescaped "-" between two others would make a range
    // in the character class, such as "+-." that also matches ","
    let parts = value.split(new RegExp(`[${delimiters.replace(/./g, '\\$&')}]`));
    if (reverse) {
        parts.reverse();
    }
    if (nr) {
        parts = parts.slice(-nr);
    }

    // no matter the expansion delimiter, values are joined with dots
    return parts.join('.');
};

/**
 * Renders macro into an output string.
 * @param {String} input Macro to evaluate
 * @param {Object} values Macro variables
 * @param {String} values.sender Sender email address
 * @param {String} values.ip Sender IP address
 * @param {String} values.helo Client's HELO/EHLO domain
 * @param {String} [values.mta] Hostname of the MTA or MX server that processes the message
 * @param {String} [values.domain] Domain currently being evaluated by check_host(), changes on include/redirect recursion (RFC 7208 sections 5.2, 6.1)
 * @param {String} [values.p] Validated domain name of the client IP (RFC 7208 section 7.3), "unknown" if not set
 * @param {Object} [values.addr] `values.ip` parsed with parseIp(), if the caller already has it
 * @param {Object} [options]
 * @param {Boolean} [options.lowercase] If true, lower case the literal parts. The macros are left as
 *        they are, an uppercase macro letter means URL escaping
 */
const macro = (input: string | null | undefined, values?: MacroValues | null, options?: { lowercase?: boolean | undefined }): string => {
    input = (input || '').toString();

    let literal = (text: string): string => (options?.lowercase ? text.toLowerCase() : text);

    if (input.indexOf('%') < 0) {
        // nothing to expand
        return literal(input);
    }

    let { sender, ip, helo, mta, domain, p, addr } = values || {};

    sender = (sender || '').toString();
    ip = (ip || '').toString();
    helo = (helo || '').toString();

    // the local-part may be a quoted string that contains "@", the domain follows the last "@"
    let atPos = sender.lastIndexOf('@');
    let senderLocal = atPos >= 0 ? sender.substring(0, atPos) : '';
    let senderDomain = atPos >= 0 ? sender.slice(atPos + 1) : sender;

    // the caller can pass the client IP already parsed, it is then not parsed again
    let parsedIp = addr || parseIp(ip);
    let vStr = parsedIp ? (parsedIp.kind() === 'ipv4' ? 'in-addr' : 'ip6') : '';

    let expand = (body: string): string => {
        // macro letters
        let curval = '';
        // the macro body of %{...} is never empty
        let macroChar = body.charAt(0);

        switch (macroChar.toLowerCase()) {
            case 's':
                curval = sender;
                break;

            case 'l':
                curval = senderLocal;
                break;

            case 'o':
                curval = senderDomain;
                break;

            case 'p':
                // validated domain name of the client IP, resolved by the caller (RFC 7208 section 7.3)
                curval = p || 'unknown';
                break;

            case 'd':
                // current <domain> of check_host(), not the sender domain (these only match at the top level)
                curval = domain || senderDomain;
                break;

            case 'i':
                if (!parsedIp) {
                    throw new Error(`Invalid IP address ${ip}`);
                }
                curval = parsedIp.toNormalizedString();
                if (parsedIp.kind() === 'ipv6') {
                    curval = curval
                        .split(':')
                        .flatMap(p => {
                            if (p.length < 4) {
                                p = '0'.repeat(4 - p.length) + p;
                            }
                            return p.split('');
                        })
                        .join('.');
                }
                break;

            case 'v':
                curval = vStr;
                break;

            case 'h':
                curval = helo || `[${parsedIp ? parsedIp.toString() : ip}]`;
                break;

            case 'c':
                if (!parsedIp) {
                    throw new Error(`Invalid IP address ${ip}`);
                }
                curval = parsedIp.toString();
                break;

            case 'r':
                curval = mta || os.hostname();
                break;

            case 't':
                curval = Math.round(Date.now() / 1000).toString();
                break;

            default: {
                let err: SPFError = new Error('Syntax error on parsing macro');
                err.spfResult = { error: 'permerror', text: `Unknown macro letter "${macroChar}"` };
                throw err;
            }
        }

        curval = transform(curval, body.slice(1));

        // uppercase macros expand exactly as their lowercase equivalents, and are then URL escaped (RFC 7208 section 7.3)
        if (macroChar !== macroChar.toLowerCase()) {
            curval = urlEscape(curval);
        }

        return curval;
    };

    // matchAll() is lazy, so the first syntax error ends the scan. Finding all the matches first
    // would look for the end of every unclosed "%{" in the rest of the input
    let output = '';
    let pos = 0;
    for (let match of input.matchAll(/%%|%_|%-|%\{([^}]+)\}|%/g)) {
        let token = match[0];
        output += literal(input.slice(pos, match.index));
        pos = match.index + token.length;

        if (token === '%') {
            // Lone % found
            let err: SPFError = new Error('Syntax error on parsing macro');
            err.spfResult = { error: 'permerror', text: `Unexpected % in macro` };
            throw err;
        }

        output += ESCAPES[token] ?? expand(match[1]);
    }

    return output + literal(input.slice(pos));
};

export default macro;
