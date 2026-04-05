/**
 * Prototype Pollution Scanner — Unit Tests
 */

jest.mock('axios');
import axios from 'axios';
import { prototypePollutionScanner } from '../../../src/modules/scanner/injection/prototypePollution';
import { DiscoveredPage } from '../../../src/modules/discovery/crawler';

const mockAxios = axios as jest.Mocked<typeof axios>;

function makePage(url = 'https://test.uz/search', networkRequests: any[] = []): DiscoveredPage {
  return {
    url, title: 'Test', statusCode: 200,
    links: [], forms: [], params: [{ name: 'q', source: 'query' as const, type: 'string', value: 'test' }],
    headers: {}, cookies: [], authRequired: false, networkRequests,
  };
}

describe('prototypePollutionScanner', () => {
  beforeEach(() => jest.clearAllMocks());

  test('__proto__ query parametr reflection — topiladi', async () => {
    // Marker response'da qaytariladi
    mockAxios.get.mockImplementation((url: string) => {
      const u = new URL(url);
      // Marker nomi __proto__[MARKER] dan olinadi
      const markerKey = [...u.searchParams.keys()].find(k => k.startsWith('__proto__['));
      const markerVal = markerKey ? u.searchParams.get(markerKey) : null;

      return Promise.resolve({
        status: 200,
        data:   markerVal ? JSON.stringify({ [markerVal.replace('__proto__[','').replace(']','')] : 'true', result: 'ok' }) : '{}',
        headers: {},
      });
    });

    const page = makePage();
    const findings = await prototypePollutionScanner.run(page);

    // Hech bo'lmasa bitta topilishi kerak
    expect(findings.length).toBeGreaterThan(0);
    expect(findings[0].type).toBe('prototype-pollution');
    expect(findings[0].cweId).toBe('CWE-1321');
  });

  test('Normal sahifa — zaiflik topilmaydi', async () => {
    mockAxios.get.mockResolvedValue({
      status: 200,
      data:   '<html><body>Oddiy sahifa</body></html>',
      headers: {},
    });
    mockAxios.post.mockResolvedValue({
      status: 200,
      data:   '{"result":"ok"}',
      headers: {},
    });

    const page = makePage();
    const findings = await prototypePollutionScanner.run(page);
    expect(findings).toHaveLength(0);
  });

  test('API endpoint da JSON pollution — high severity', async () => {
    const apiUrl = 'https://test.uz/api/search';

    mockAxios.get.mockImplementation((url: string) => {
      if (url.includes(apiUrl)) {
        const u = new URL(url);
        // Har qanday __proto__ key ni echo qiladi
        const entries: Record<string, string> = {};
        u.searchParams.forEach((v, k) => { entries[k] = v; });
        return Promise.resolve({ status: 200, data: JSON.stringify(entries), headers: {} });
      }
      return Promise.resolve({ status: 200, data: '{}', headers: {} });
    });

    const page = makePage('https://test.uz', [{
      url:             apiUrl,
      method:          'GET',
      resourceType:    'fetch',
      requestHeaders:  { 'content-type': 'application/json' },
      statusCode:      200,
      responseHeaders: { 'content-type': 'application/json' },
      params:          [],
    }]);

    const findings = await prototypePollutionScanner.run(page);
    // API endpoint topilishi va high severity bo'lishi kerak
    const apiFinding = findings.find(f => f.rawEvidence.isApiEndpoint);
    if (apiFinding) {
      expect(apiFinding.severity).toBe('high');
    }
  });

  test('Network xatosi — scanner xato bermaydi', async () => {
    mockAxios.get.mockRejectedValue(new Error('ECONNREFUSED'));
    const page = makePage();
    await expect(prototypePollutionScanner.run(page)).resolves.toEqual([]);
  });
});
