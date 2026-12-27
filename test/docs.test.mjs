import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

test('SDK guides and package metadata link directly to the localized documentation', () => {
  const links = {
    'README.md': 'agents/',
    'README.ko.md': 'ko/agents/',
    'package.json': 'agents/',
    'jvm/README.md': 'api/',
    'jvm/README.ko.md': 'ko/api/',
    'jvm/examples/spring-boot/README.md': 'api/',
    'jvm/pom.xml': 'api/',
  };
  for (const [file, path] of Object.entries(links)) {
    const content = readFileSync(new URL('../' + file, import.meta.url), 'utf8');
    const url = 'https://docs.seallar.com/' + path;
    if (file === 'package.json') assert.equal(JSON.parse(content).homepage, url);
    else if (file === 'jvm/pom.xml') assert.ok(content.includes(`<url>${url}</url>`), file);
    else assert.ok(content.includes(`](${url})`), file);
    assert.doesNotMatch(content, /https?:\/\/seallar\.com\/(?:ko\/)?docs(?:\/|\b)/, file);
  }
});
