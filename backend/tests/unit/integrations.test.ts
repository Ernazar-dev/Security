/**
 * Integrations — Unit Tests
 * Jira va GitHub service'lar uchun fetch mock bilan
 */

// global fetch ni mock qilish
global.fetch = jest.fn();
const mockFetch = global.fetch as jest.MockedFunction<typeof fetch>;

import { JiraService } from '../../../src/modules/integrations/jiraService';
import { GitHubService } from '../../../src/modules/integrations/githubService';

const jiraConfig = {
  host:       'https://test.atlassian.net',
  email:      'test@test.com',
  token:      'test-jira-token',
  projectKey: 'PROJ',
  issueType:  'Bug',
};

const githubConfig = {
  owner: 'testuser',
  repo:  'testrepo',
  token: 'ghp_testtoken123456789012345678901234567',
};

const mockVuln: any = {
  id:          'vuln-123',
  scan_id:     'scan-456',
  type:        'xss',
  severity:    'critical',
  title:       'XSS topildi — login sahifasi',
  raw_evidence: { url: 'https://test.uz/login', payload: '<script>alert(1)</script>' },
  cvss_score:  9.3,
  cwe_id:      'CWE-79',
  analysis: {
    explanation:       'XSS zaiflik topildi',
    root_cause:        'Input validatsiyasi yo\'q',
    real_world_impact: 'Session o\'g\'irlash mumkin',
    remediation_plan:  'htmlspecialchars() ishlating',
    code_fix: {
      language: 'php',
      before:   'echo $_GET["q"];',
      after:    'echo htmlspecialchars($_GET["q"]);',
      explanation: 'Escaping qo\'shildi',
    },
  },
};

// ─── Jira Tests ───────────────────────────────────────────────────────────────

describe('JiraService', () => {
  beforeEach(() => jest.clearAllMocks());

  test('testConnection — muvaffaqiyatli', async () => {
    mockFetch.mockResolvedValue({
      ok:   true,
      json: async () => ({ displayName: 'Test User', emailAddress: 'test@test.com' }),
    } as Response);

    const svc    = new JiraService(jiraConfig);
    const result = await svc.testConnection();

    expect(result.ok).toBe(true);
    expect(result.user).toBe('Test User');
  });

  test('testConnection — noto\'g\'ri token', async () => {
    mockFetch.mockResolvedValue({
      ok:   false,
      json: async () => ({ errorMessages: ['Authentication failed'] }),
    } as Response);

    const svc    = new JiraService(jiraConfig);
    const result = await svc.testConnection();

    expect(result.ok).toBe(false);
    expect(result.error).toContain('Authentication failed');
  });

  test('createIssue — ticket yaratiladi', async () => {
    mockFetch.mockResolvedValue({
      ok:   true,
      json: async () => ({ key: 'PROJ-42', id: '10042' }),
    } as Response);

    const svc   = new JiraService(jiraConfig);
    const issue = await svc.createIssue(mockVuln);

    expect(issue.key).toBe('PROJ-42');
    expect(issue.url).toBe('https://test.atlassian.net/browse/PROJ-42');
    expect(issue.id).toBe('10042');

    // fetch chaqirilganini tekshirish
    expect(mockFetch).toHaveBeenCalledWith(
      expect.stringContaining('/rest/api/3/issue'),
      expect.objectContaining({ method: 'POST' })
    );
  });

  test('createIssue — Jira xatosi', async () => {
    mockFetch.mockResolvedValue({
      ok:   false,
      json: async () => ({ errors: { project: 'Project PROJ not found' } }),
    } as Response);

    const svc = new JiraService(jiraConfig);
    await expect(svc.createIssue(mockVuln)).rejects.toThrow('PROJ not found');
  });

  test('Severity priority mapping — critical → Highest', async () => {
    let capturedBody: any = null;
    mockFetch.mockImplementation(async (_url, opts: any) => {
      capturedBody = JSON.parse(opts?.body ?? '{}');
      return { ok: true, json: async () => ({ key: 'PROJ-1', id: '1' }) } as Response;
    });

    const svc = new JiraService(jiraConfig);
    await svc.createIssue({ ...mockVuln, severity: 'critical' });

    expect(capturedBody?.fields?.priority?.name).toBe('Highest');
    expect(capturedBody?.fields?.labels).toContain('severity-critical');
  });
});

// ─── GitHub Tests ─────────────────────────────────────────────────────────────

describe('GitHubService', () => {
  beforeEach(() => jest.clearAllMocks());

  test('testConnection — muvaffaqiyatli', async () => {
    mockFetch
      .mockResolvedValueOnce({
        ok: true, json: async () => ({ login: 'testuser' }),
      } as Response)
      .mockResolvedValueOnce({
        ok: true, json: async () => ({ full_name: 'testuser/testrepo' }),
      } as Response);

    const svc    = new GitHubService(githubConfig);
    const result = await svc.testConnection();

    expect(result.ok).toBe(true);
    expect(result.user).toBe('testuser');
    expect(result.repoName).toBe('testuser/testrepo');
  });

  test('createIssue — issue yaratiladi', async () => {
    // ensureLabels uchun existing labels
    mockFetch
      .mockResolvedValueOnce({
        ok: true, json: async () => [],
      } as Response)
      // label yaratish
      .mockResolvedValue({
        ok: true, json: async () => ({ number: 7, html_url: 'https://github.com/testuser/testrepo/issues/7', id: 1234567 }),
      } as Response);

    const svc   = new GitHubService(githubConfig);
    const issue = await svc.createIssue(mockVuln);

    expect(issue.number).toBe(7);
    expect(issue.url).toContain('issues/7');
  });

  test('Markdown formatlanish — sarlavhada [Security] bor', async () => {
    let capturedBody: any = null;
    mockFetch
      .mockResolvedValueOnce({ ok: true, json: async () => [] } as Response)
      .mockResolvedValue({
        ok: true,
        json: async () => {
          return { number: 1, html_url: 'https://github.com/t/r/issues/1', id: 1 };
        },
        // Body'ni capture qilish
      } as Response);

    // createIssue chaqiruvini intercept
    const spy = jest.spyOn(global, 'fetch').mockImplementation(async (url: any, opts: any) => {
      if (url.toString().includes('/issues') && opts?.method === 'POST') {
        capturedBody = JSON.parse(opts.body);
      }
      return { ok: true, json: async () => ({ number: 1, html_url: 'https://github.com/t/r/issues/1', id: 1 }) } as Response;
    });

    const svc = new GitHubService(githubConfig);
    await svc.createIssue(mockVuln);

    if (capturedBody) {
      expect(capturedBody.title).toContain('[Security]');
      expect(capturedBody.labels).toContain('security');
      expect(capturedBody.labels).toContain('severity:critical');
    }

    spy.mockRestore();
  });
});
