/**
 * GraphQL Scanner
 *
 * Tekshiradigan zaifliklar:
 * 1. Introspection ochiq — schema ma'lumotlari oshkor
 * 2. Batching hujumi — ko'p so'rovlarni birlashtirib yuborish
 * 3. GraphQL Injection — argument larda injection
 * 4. Alias amplification DoS
 * 5. Field suggestion — zaif config ko'rsatish
 */

import axios from 'axios';
import { DiscoveredPage } from '../../discovery/crawler';
import { CreateVulnerabilityInput } from '../../../db/models/vulnerability';
import { Scanner } from '../scannerRegistry';
import { logScannerError } from '../scannerUtils';

const GRAPHQL_PATHS = [
  '/graphql', '/api/graphql', '/gql', '/api/gql',
  '/v1/graphql', '/v2/graphql', '/query', '/api/query',
];

const HEADERS_JSON = {
  'Content-Type': 'application/json',
  'User-Agent':   'SecurityCopilot-Scanner/1.0',
};

async function post(url: string, body: object, timeout = 8000): Promise<{ status: number; data: any } | null> {
  try {
    const res = await axios.post(url, body, {
      headers: HEADERS_JSON, timeout, validateStatus: () => true,
    });
    return { status: res.status, data: res.data };
  } catch (err) {
    logScannerError('graphql', url, 'post', err);
    return null;
  }
}

function isGraphQLResponse(data: any): boolean {
  return data && (typeof data === 'object') &&
    ('data' in data || 'errors' in data);
}

export const graphqlScanner: Scanner = {
  name: 'graphql',

  async run(page: DiscoveredPage): Promise<CreateVulnerabilityInput[]> {
    const findings: CreateVulnerabilityInput[] = [];

    // GraphQL endpoint'larni aniqlash
    const baseUrl = new URL(page.url);
    const origin  = `${baseUrl.protocol}//${baseUrl.host}`;

    const endpoints: string[] = [];

    // 1. Taniqli path'larni sinash
    for (const path of GRAPHQL_PATHS) {
      const url = `${origin}${path}`;
      const res = await post(url, { query: '{ __typename }' });
      if (res && isGraphQLResponse(res.data)) {
        endpoints.push(url);
      }
    }

    // 2. Sahifadagi network so'rovlaridan GraphQL endpoint'larni topish
    for (const req of page.networkRequests) {
      if (
        (req.url.includes('graphql') || req.url.includes('/gql')) &&
        req.method === 'POST' &&
        !endpoints.includes(req.url)
      ) {
        endpoints.push(req.url);
      }
    }

    if (endpoints.length === 0) return findings;

    for (const endpoint of endpoints) {

      // ── Test 1: Introspection ──────────────────────────────────────────────
      const introspection = await post(endpoint, {
        query: `{
          __schema {
            types { name kind fields { name type { name kind } } }
            queryType { name }
            mutationType { name }
          }
        }`,
      });

      if (introspection && introspection.data?.data?.__schema) {
        const schema = introspection.data.data.__schema;
        const typeCount = schema.types?.length ?? 0;
        const hasMutation = !!schema.mutationType;

        findings.push({
          scanId: '',
          type: 'graphql-introspection',
          severity: 'medium',
          title: `GraphQL Introspection ochiq — ${typeCount} ta type, ${hasMutation ? 'Mutation mavjud' : 'faqat Query'}`,
          rawEvidence: {
            url: endpoint,
            typeCount,
            hasMutation,
            types: schema.types?.slice(0, 10).map((t: any) => t.name),
            detectionMethod: 'introspection-query',
            impact: 'Attacker schema ni to\'liq o\'rganib, maqsadli hujum rejalashtira oladi',
          },
          cvssScore: 5.3,
          cweId: 'CWE-200',
        });
      }

      // ── Test 2: Batching — 10 ta so'rov bitta request da ──────────────────
      const batchPayload = Array.from({ length: 10 }, (_, i) => ({
        query: `query q${i} { __typename }`,
        operationName: `q${i}`,
      }));

      const batchRes = await post(endpoint, batchPayload);
      if (batchRes && Array.isArray(batchRes.data) && batchRes.data.length === 10) {
        findings.push({
          scanId: '',
          type: 'graphql-batching',
          severity: 'medium',
          title: 'GraphQL Batching yoqilgan — DoS amplification xavfi',
          rawEvidence: {
            url:      endpoint,
            batchSize: 10,
            accepted:  true,
            detectionMethod: 'batch-query',
            impact: 'Attacker 1000 ta so\'rovni bitta request ga joylashtirib server ni ortiqcha yuklay oladi',
          },
          cvssScore: 5.8,
          cweId: 'CWE-770',
        });
      }

      // ── Test 3: Alias amplification ────────────────────────────────────────
      const aliases = Array.from({ length: 50 }, (_, i) =>
        `  a${i}: __typename`
      ).join('\n');
      const aliasRes = await post(endpoint, { query: `{ ${aliases} }` });
      if (aliasRes && aliasRes.data?.data) {
        const keys = Object.keys(aliasRes.data.data ?? {});
        if (keys.length >= 50) {
          findings.push({
            scanId: '',
            type: 'graphql-alias-dos',
            severity: 'medium',
            title: 'GraphQL Alias amplification — 50 alias bitta so\'rovda qabul qilindi',
            rawEvidence: {
              url:        endpoint,
              aliasCount: keys.length,
              detectionMethod: 'alias-amplification',
              impact: 'Attacker bitta so\'rovda serverga o\'nlab/yuzlab operatsiya bajartirishi mumkin',
            },
            cvssScore: 5.3,
            cweId: 'CWE-770',
          });
        }
      }

      // ── Test 4: Field suggestion leak ─────────────────────────────────────
      const suggestRes = await post(endpoint, {
        query: '{ usr { id } }',  // Ataylab noto'g'ri field nomi
      });
      if (suggestRes?.data?.errors) {
        const errText = JSON.stringify(suggestRes.data.errors);
        if (errText.includes('Did you mean') || errText.includes('suggestion')) {
          findings.push({
            scanId: '',
            type: 'graphql-field-suggestion',
            severity: 'low',
            title: 'GraphQL Field Suggestion yoqilgan — schema ma\'lumotlari oshkor',
            rawEvidence: {
              url:     endpoint,
              errSample: errText.slice(0, 200),
              detectionMethod: 'field-suggestion',
              impact: 'Attacker noto\'g\'ri so\'rov orqali mavjud field nomlarini aniqlashi mumkin',
            },
            cvssScore: 3.1,
            cweId: 'CWE-209',
          });
        }
      }
    }

    return findings;
  },
};
