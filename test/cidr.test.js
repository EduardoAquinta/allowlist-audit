import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseCidr, contains, overlaps, isPrivate, networkAddress } from '../src/cidr.js';

test('parses IPv4 and normalises host bits', () => {
  const c = parseCidr('203.0.113.77/28');
  assert.equal(c.version, 4);
  assert.equal(networkAddress(c), '203.0.113.64');
  assert.equal(c.size, 16n);
  assert.equal(parseCidr('1.2.3.4').prefix, 32);
});

test('parses IPv6 including :: and embedded IPv4', () => {
  assert.equal(parseCidr('2001:db8::/32').prefix, 32);
  assert.ok(contains(parseCidr('2001:db8::/32'), parseCidr('2001:db8:1:2::5')));
  assert.ok(contains(parseCidr('::ffff:0:0/96'), parseCidr('::ffff:192.0.2.1')));
});

test('rejects garbage', () => {
  for (const bad of ['', '1.2.3', '1.2.3.256', '1.2.3.4/33', '2001:::1', 'abc', '1.2.3.4/8/1']) assert.equal(parseCidr(bad), null, bad);
});

test('contains / overlaps', () => {
  assert.ok(contains(parseCidr('10.0.0.0/8'), parseCidr('10.1.2.0/24')));
  assert.ok(!contains(parseCidr('10.1.2.0/24'), parseCidr('10.0.0.0/8')));
  assert.ok(overlaps(parseCidr('10.1.2.0/24'), parseCidr('10.0.0.0/8')));
  assert.ok(!overlaps(parseCidr('10.0.0.0/8'), parseCidr('2001:db8::/32')));
});

test('private ranges', () => {
  assert.ok(isPrivate(parseCidr('192.168.1.0/24')));
  assert.ok(isPrivate(parseCidr('100.64.0.1')));
  assert.ok(!isPrivate(parseCidr('203.0.113.1')));
  assert.ok(!isPrivate(parseCidr('0.0.0.0/0')));
});
