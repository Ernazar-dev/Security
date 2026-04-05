/**
 * GraphQL Scanner — Unit Tests
 */

import { graphqlScanner } from '../../../src/modules/scanner/graphql/graphqlScanner';
import { DiscoveredPage } from '../../../src/modules/discovery/crawler';

jest.mock('axios');
import axios from 'axios';
const mockAxios = axios as jest.Mocked<typeof axios>;

function makePage(url = 'https://test.uz', networkRequests: any[] = []): DiscoveredPage {
  return {
    url, title: 'Test', statusCode: 200,
    links: [], forms: [], params: [],
    headers: {}, cookies: [], authRequired: false,
    networkRequests,
  };
}

describe('graphqlScanner', () => {
  beforeEach(() => jest.clearAllMocks());

  test('Introspection ochiq bo\'lsa topiladi', async () => {
    mockAxios.post.mockResolvedValue({
      status: 200,
      data: {
        data: {
          __schema: {
            types: [
              { name: 'Query', kind: 'OBJECT', fields: [] },
              { name: 'User',  kind: 'OBJECT', fields: [] },
              { name: 'Post',  kind: 'OBJECT', fields: [] },
            ],
            queryType:    { name: 'Query' },
            mutationType: { name: 'Mutation' },
          },
        },
      },
    });

    const page = makePage('https://test.uz/graphql');
    const findings = await graphqlScanner.run(page);

    const introspection = findings.find(f => f.type === 'graphql-introspection');
    expect(introspection).toBeDefined();
    expect(introspection!.severity).toBe('medium');
    expect(introspection!.rawEvidence.typeCount).toBe(3);
    expect(introspection!.rawEvidence.hasMutation).toBe(true);
  });

  test('Batching qabul qilinsa topiladi', async () => {
    // Birinchi so'rov (introspection) — ma'lumot yo'q
    // Ikkinchi so'rov (batch) — 10 ta javob
    mockAxios.post
      .mockResolvedValueOnce({ status: 200, data: { data: { __typename: 'Query' } } }) // introspection test
      .mockResolvedValueOnce({ status: 200, data: Array.from({ length: 10 }, () => ({ data: { __typename: 'Query' } })) }) // batch
      .mockResolvedValue({ status: 200, data: {} }); // qolganlar

    const page = makePage('https://test.uz/graphql');
    const findings = await graphqlScanner.run(page);

    const batching = findings.find(f => f.type === 'graphql-batching');
    expect(batching).toBeDefined();
    expect(batching!.rawEvidence.batchSize).toBe(10);
  });

  test('GraphQL endpoint yo\'q bo\'lsa hech narsa topilmaydi', async () => {
    mockAxios.post.mockResolvedValue({
      status: 404,
      data: 'Not Found',
    });

    const page = makePage('https://test.uz/about');
    const findings = await graphqlScanner.run(page);
    expect(findings).toHaveLength(0);
  });

  test('Field suggestion leak aniqlanadi', async () => {
    mockAxios.post
      .mockResolvedValueOnce({ status: 200, data: { data: { __schema: { types: [{ name: 'Q', kind: 'OBJECT', fields: [] }], queryType: { name: 'Q' }, mutationType: null } } } })
      .mockResolvedValueOnce({ status: 200, data: [] })
      .mockResolvedValueOnce({ status: 200, data: { data: {} } })  // alias
      .mockResolvedValueOnce({ status: 200, data: {  // field suggestion
        errors: [{ message: 'Cannot query field "usr". Did you mean "user"?' }],
      } });

    const page = makePage('https://test.uz/graphql');
    const findings = await graphqlScanner.run(page);

    const suggestion = findings.find(f => f.type === 'graphql-field-suggestion');
    expect(suggestion).toBeDefined();
    expect(suggestion!.severity).toBe('low');
  });
});
