/**
 * SSTI Scanner — Unit Tests
 */

import { sstiScanner } from '../../../src/modules/scanner/ssti/sstiScanner';
import { DiscoveredPage } from '../../../src/modules/discovery/crawler';

jest.mock('axios');
import axios from 'axios';
const mockAxios = axios as jest.Mocked<typeof axios>;

function makePage(params: Array<{ name: string }> = [], forms: any[] = []): DiscoveredPage {
  return {
    url: 'https://test.uz/search',
    title: 'Test', statusCode: 200,
    links: [], forms, params: params.map(p => ({
      name: p.name, source: 'query' as const, type: 'string', value: 'test',
    })),
    headers: {}, cookies: [], authRequired: false, networkRequests: [],
  };
}

describe('sstiScanner', () => {
  beforeEach(() => jest.clearAllMocks());

  test('Jinja2 {{7*7}} → 49 topiladi', async () => {
    mockAxios.get.mockResolvedValue({
      status: 200, data: '<html>Natija: 49 ta mahsulot topildi</html>',
    });

    const page = makePage([{ name: 'q' }]);
    const findings = await sstiScanner.run(page);

    expect(findings.length).toBeGreaterThan(0);
    expect(findings[0].type).toBe('ssti');
    expect(findings[0].severity).toBe('critical');
    expect(findings[0].rawEvidence.engine).toContain('Jinja2');
    expect(findings[0].rawEvidence.payload).toBe('{{7*7}}');
  });

  test('FreeMarker ${7*7} → 49 topiladi', async () => {
    mockAxios.get
      .mockResolvedValueOnce({ status: 200, data: 'normal page' })   // Jinja2 — topilmadi
      .mockResolvedValueOnce({ status: 200, data: 'normal' })         // Jinja2 filter
      .mockResolvedValueOnce({ status: 200, data: 'normal' })         // Twig
      .mockResolvedValueOnce({ status: 200, data: 'normal' })         // Smarty
      .mockResolvedValueOnce({ status: 200, data: 'Xush kelibsiz, 49!' }); // FreeMarker

    const page = makePage([{ name: 'template' }]);
    const findings = await sstiScanner.run(page);

    expect(findings.length).toBeGreaterThan(0);
    expect(findings[0].rawEvidence.engine).toContain('FreeMarker');
  });

  test('Normal sahifa — zaiflik topilmaydi', async () => {
    mockAxios.get.mockResolvedValue({
      status: 200, data: '<html>Oddiy sahifa matni</html>',
    });

    const page = makePage([{ name: 'q' }]);
    const findings = await sstiScanner.run(page);
    expect(findings).toHaveLength(0);
  });

  test('Parametrsiz sahifa — scan o\'tkazib yuboriladi', async () => {
    const page = makePage([]);
    const findings = await sstiScanner.run(page);
    expect(findings).toHaveLength(0);
    expect(mockAxios.get).not.toHaveBeenCalled();
  });

  test('id parametri — SSTI testdan o\'tkazilmaydi', async () => {
    // 'id', 'page', 'limit' kabi parametrlar testlanmaydi
    mockAxios.get.mockResolvedValue({ status: 200, data: '49' });

    const page = makePage([{ name: 'id' }, { name: 'page' }, { name: 'limit' }]);
    const findings = await sstiScanner.run(page);
    expect(findings).toHaveLength(0);
  });

  test('Form da SSTI topiladi', async () => {
    mockAxios.post.mockResolvedValue({
      status: 200, data: '<div>Salom 49 nafar foydalanuvchi!</div>',
    });

    const page = makePage([], [{
      action: 'https://test.uz/submit',
      method: 'POST',
      inputs: [{ name: 'message', type: 'text', required: false }],
    }]);

    const findings = await sstiScanner.run(page);
    expect(findings.length).toBeGreaterThan(0);
    expect(findings[0].rawEvidence.source).toBe('form');
  });

  test('Network xatosi — scanner xato bermaydi', async () => {
    mockAxios.get.mockRejectedValue(new Error('ECONNREFUSED'));

    const page = makePage([{ name: 'q' }]);
    await expect(sstiScanner.run(page)).resolves.toEqual([]);
  });
});
