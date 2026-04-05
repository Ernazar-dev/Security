/**
 * SQL Injection Scanner — Unit Tests
 *
 * Mock HTTP server bilan — haqiqiy so'rovlar yuborilmaydi.
 * Nock kutubxonasi HTTP so'rovlarni ushlab, mock response qaytaradi.
 */

import { sqlInjectionScanner } from '../../../src/modules/scanner/injection/sqlInjection';
import { DiscoveredPage } from '../../../src/modules/discovery/crawler';

// axios ni mock qilamiz
jest.mock('axios');
import axios from 'axios';
const mockAxios = axios as jest.Mocked<typeof axios>;

// baselineCache ni mock qilamiz
jest.mock('../../../src/modules/scanner/baseline/baselineCache', () => ({
  getBaseline: jest.fn().mockResolvedValue({
    medianLength:    1000,
    avgMs:           200,
    lengthThreshold: 100,
    stdDev:          30,
  }),
  isSignificantDiff: jest.fn().mockReturnValue({ significant: false, sigma: 0 }),
}));

// Test sahifasi
function makePage(params: Array<{ name: string; value?: string }>): DiscoveredPage {
  return {
    url:             'https://test-target.uz/products',
    title:           'Test',
    statusCode:      200,
    links:           [],
    forms:           [],
    params:          params.map(p => ({ name: p.name, source: 'query' as const, type: 'string', value: p.value ?? '1' })),
    headers:         {},
    cookies:         [],
    authRequired:    false,
    networkRequests: [],
  };
}

describe('sqlInjectionScanner', () => {

  beforeEach(() => {
    jest.clearAllMocks();
  });

  // ── 1. Error-based detection ──────────────────────────────────────────────

  test('MySQL xato xabari aniqlanadi', async () => {
    mockAxios.get.mockResolvedValue({
      data: "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version",
      status: 200,
      headers: {},
    });

    const page = makePage([{ name: 'id', value: '1' }]);
    const findings = await sqlInjectionScanner.run(page);

    expect(findings.length).toBeGreaterThan(0);
    expect(findings[0].type).toBe('sqli');
    expect(findings[0].severity).toBe('critical');
    expect(findings[0].rawEvidence.detectionMethod).toBe('error-based');
    expect(findings[0].rawEvidence.dbDetected).toBe('MySQL');
  });

  test('PostgreSQL xato xabari aniqlanadi', async () => {
    mockAxios.get.mockResolvedValue({
      data: "ERROR:  syntax error at or near \"'\" at character 15",
      status: 200,
      headers: {},
    });

    const page = makePage([{ name: 'user_id', value: '5' }]);
    const findings = await sqlInjectionScanner.run(page);

    expect(findings.length).toBeGreaterThan(0);
    expect(findings[0].rawEvidence.dbDetected).toBe('PostgreSQL');
  });

  test('Oracle xato xabari aniqlanadi', async () => {
    mockAxios.get.mockResolvedValue({
      data: "ORA-01756: quoted string not properly terminated",
      status: 200,
      headers: {},
    });

    const page = makePage([{ name: 'product_id', value: '10' }]);
    const findings = await sqlInjectionScanner.run(page);

    expect(findings.length).toBeGreaterThan(0);
    expect(findings[0].rawEvidence.dbDetected).toBe('Oracle');
  });

  // ── 2. Xavfsiz sahifa — zaiflik yo'q ─────────────────────────────────────

  test('Normal javob — zaiflik topilmaydi', async () => {
    mockAxios.get.mockResolvedValue({
      data: "<html><body>Mahsulot ro'yxati</body></html>",
      status: 200,
      headers: {},
    });

    const page = makePage([{ name: 'id', value: '1' }]);
    const findings = await sqlInjectionScanner.run(page);

    expect(findings).toHaveLength(0);
  });

  // ── 3. Query parametri yo'q ───────────────────────────────────────────────

  test('Query parametrsiz sahifa — scan o\'tkazib yuboriladi', async () => {
    const page: DiscoveredPage = {
      url:             'https://test-target.uz/about',
      title:           'About',
      statusCode:      200,
      links:           [],
      forms:           [],
      params:          [],
      headers:         {},
      cookies:         [],
      authRequired:    false,
      networkRequests: [],
    };
    const findings = await sqlInjectionScanner.run(page);
    expect(findings).toHaveLength(0);
    expect(mockAxios.get).not.toHaveBeenCalled();
  });

  // ── 4. PHP MySQL pattern ──────────────────────────────────────────────────

  test('PHP mysqli xato aniqlanadi', async () => {
    mockAxios.get.mockResolvedValue({
      data: "Warning: mysqli_fetch_array() expects parameter 1",
      status: 200,
      headers: {},
    });

    const page = makePage([{ name: 'cat', value: '3' }]);
    const findings = await sqlInjectionScanner.run(page);

    expect(findings.length).toBeGreaterThan(0);
    expect(findings[0].rawEvidence.dbDetected).toBe('MySQL/PHP');
  });

  // ── 5. CVSS score tekshiruvi ──────────────────────────────────────────────

  test('Error-based CVSS score 9.3', async () => {
    mockAxios.get.mockResolvedValue({
      data: "MySQLSyntaxErrorException: You have an error",
      status: 200,
      headers: {},
    });

    const page = makePage([{ name: 'q', value: 'test' }]);
    const findings = await sqlInjectionScanner.run(page);

    expect(findings.length).toBeGreaterThan(0);
    expect(findings[0].cvssScore).toBe(9.3);
    expect(findings[0].cweId).toBe('CWE-89');
  });

  // ── 6. Network xatosi — scanner to'xtamaydi ──────────────────────────────

  test('Network xatosi bo\'lsa scanner davom etadi', async () => {
    mockAxios.get.mockRejectedValue(new Error('ECONNREFUSED'));

    const page = makePage([{ name: 'id', value: '1' }]);
    await expect(sqlInjectionScanner.run(page)).resolves.toEqual([]);
  });
});
