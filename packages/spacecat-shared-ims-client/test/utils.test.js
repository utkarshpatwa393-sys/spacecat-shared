/*
 * Copyright 2025 Adobe. All rights reserved.
 * This file is licensed to you under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License. You may obtain a copy
 * of the License at http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under
 * the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR REPRESENTATIONS
 * OF ANY KIND, either express or implied. See the License for the specific language
 * governing permissions and limitations under the License.
 */

import { expect } from 'chai';
import { encrypt, decrypt, extractGuidAndAuthSource } from '../src/utils.js';

describe('Utils Tests', () => {
  describe('extractGuidAndAuthSource', () => {
    it('extracts guid and authSource for valid IMS IDs', () => {
      expect(extractGuidAndAuthSource('test-guid@c62f24cc5b5b7e0e0a494004')).to.deep.equal({
        guid: 'test-guid',
        authSource: 'c62f24cc5b5b7e0e0a494004',
      });
      expect(extractGuidAndAuthSource('6E14161F62BEB2990A49401A@AdobeOrg')).to.deep.equal({
        guid: '6E14161F62BEB2990A49401A',
        authSource: 'AdobeOrg',
      });
    });

    it('rejects malformed or injection-containing IMS IDs', () => {
      const invalidIds = [
        null,
        '',
        'no-at-sign',
        '@AdobeOrg',
        'guid@',
        'guid@org@extra',
        'fakeGuid&client_id=malicious_client@AdobeOrg',
        'guid@AdobeOrg&extra=1',
      ];
      invalidIds.forEach((id) => {
        expect(() => extractGuidAndAuthSource(id))
          .to.throw('Invalid IMS ID format: expected GUID@AuthSource');
      });
    });
  });

  describe('encrypt/decrypt', () => {
    it('encrypt/decrypt of a string with default values', async () => {
      const text = 'Hello, World!';
      const encrypted = await encrypt({
        secret: 'secret',
        salt: 'salt',
      }, text);

      const decrypted = await decrypt({
        secret: 'secret',
        salt: 'salt',
      }, encrypted);

      expect(decrypted).to.be.equal(text);
    });
  });
});
