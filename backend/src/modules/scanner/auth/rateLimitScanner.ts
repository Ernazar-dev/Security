import axios from 'axios';
import { DiscoveredPage } from '../../discovery/crawler';
import { CreateVulnerabilityInput } from '../../../db/models/vulnerability';
import { Scanner } from '../scannerRegistry';

export const rateLimitScanner: Scanner = {
  name: 'rate-limit',

  async run(page: DiscoveredPage): Promise<CreateVulnerabilityInput[]> {
    const findings: CreateVulnerabilityInput[] = [];

    // Only test login/auth forms
    const authForms = page.forms.filter(f =>
      f.inputs.some(i => i.type === 'password') ||
      /login|signin|auth|password|reset/i.test(f.action)
    );

    for (const form of authForms) {
      const passInput = form.inputs.find(i => i.type === 'password');
      const userInput = form.inputs.find(i =>
        i.type === 'email' || i.name.toLowerCase().includes('user') || i.name.toLowerCase().includes('email')
      );
      if (!passInput) continue;

      // Send 12 rapid wrong-password requests
      const ATTEMPTS = 8;
      const responses: number[] = [];

      for (let i = 0; i < ATTEMPTS; i++) {
        try {
          const formData: Record<string, string> = {};
          form.inputs.forEach(inp => { formData[inp.name] = 'test_garbage_value_123'; });
          if (userInput) formData[userInput.name] = `test${i}@rateLimitTest.invalid`;
          if (passInput) formData[passInput.name] = `WrongPass${i}!@#`;

          const res = await axios({
            method: form.method.toLowerCase() as 'post' | 'get',
            url: form.action,
            ...(form.method === 'GET'
              ? { params: formData }
              : { data: new URLSearchParams(formData).toString() }),
            headers: {
              'Content-Type': 'application/x-www-form-urlencoded',
              'User-Agent': 'SecurityCopilot/1.0',
              'X-Forwarded-For': `192.168.1.${100 + i}`, // simulate different IPs
            },
            timeout: 6_000,
            validateStatus: () => true,
          });

          responses.push(res.status);

          // If we get 429 Too Many Requests — rate limiting exists
          if (res.status === 429) {
            break; // Protected, stop testing
          }

          // Small delay between requests
          await new Promise(r => setTimeout(r, 150));

        } catch { responses.push(0); }
      }

      const got429    = responses.includes(429);
      const got200s   = responses.filter(s => s === 200 || s === 302).length;
      const allPassed = got200s >= ATTEMPTS * 0.75; // 80%+ of attempts succeeded

      if (!got429 && allPassed) {
        findings.push({
          scanId: '',
          type: 'no-rate-limit',
          severity: 'high',
          title: `No rate limiting on login form at ${form.action}`,
          rawEvidence: {
            formAction: form.action,
            attemptsCount: ATTEMPTS,
            successfulResponses: got200s,
            statusCodes: responses,
            impact: 'Attacker can brute-force passwords without any throttling or lockout',
          },
          cvssScore: 7.5,
          cweId: 'CWE-307',
        });
      }
    }

    return findings;
  },
};
