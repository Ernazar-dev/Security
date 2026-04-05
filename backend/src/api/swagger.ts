import swaggerJsdoc from 'swagger-jsdoc';

const options: swaggerJsdoc.Options = {
  definition: {
    openapi: '3.0.0',
    info: {
      title:       'AI Security Copilot API',
      version:     '2.0.0',
      description: `
O'zbek veb-saytlari uchun AI-powered xavfsizlik skaneri API.

**Autentifikatsiya:**
- \`Bearer <access_token>\` — JWT access token (1 soat)
- \`ApiKey <api_key>\` — foydalanuvchi API kaliti

**Rate limiting:**
- Global: 100 so'rov / 15 daqiqa
- Auth: 20 urinish / 15 daqiqa

**Scanner'lar (20 ta):**
XSS, SQL Injection, SSRF, XXE, Path Traversal, IDOR, CORS,
GraphQL, JWT, SSTI, Prototype Pollution, Business Logic,
Subdomain Takeover, va boshqalar.
      `,
      contact: {
        name:  'AI Security Copilot',
        email: 'support@securitycopilot.uz',
        url:   'https://securitycopilot.uz',
      },
      license: {
        name: 'Proprietary',
      },
    },
    servers: [
      {
        url:         'http://localhost:3000',
        description: 'Development server',
      },
      {
        url:         'https://api.securitycopilot.uz',
        description: 'Production server',
      },
    ],
    components: {
      securitySchemes: {
        BearerAuth: {
          type:         'http',
          scheme:       'bearer',
          bearerFormat: 'JWT',
          description:  'POST /api/auth/login dan olingan access token',
        },
        ApiKeyAuth: {
          type: 'apiKey',
          in:   'header',
          name: 'Authorization',
          description: 'ApiKey <your-api-key> format',
        },
      },
      schemas: {
        User: {
          type: 'object',
          properties: {
            id:          { type: 'string', format: 'uuid' },
            email:       { type: 'string', format: 'email' },
            name:        { type: 'string', nullable: true },
            plan:        { type: 'string', enum: ['free', 'pro', 'enterprise'] },
            ai_mode:     { type: 'string', enum: ['free', 'byok', 'premium'] },
            created_at:  { type: 'string', format: 'date-time' },
          },
        },
        Scan: {
          type: 'object',
          properties: {
            id:          { type: 'string', format: 'uuid' },
            user_id:     { type: 'string', format: 'uuid' },
            target_type: { type: 'string', enum: ['url', 'git'] },
            target_url:  { type: 'string', format: 'uri', nullable: true },
            status:      {
              type: 'string',
              enum: ['queued','discovering','interacting','scanning','analyzing','reporting','done','failed'],
            },
            progress:    { type: 'integer', minimum: 0, maximum: 100 },
            created_at:  { type: 'string', format: 'date-time' },
          },
        },
        Vulnerability: {
          type: 'object',
          properties: {
            id:           { type: 'string', format: 'uuid' },
            scan_id:      { type: 'string', format: 'uuid' },
            type:         { type: 'string', example: 'xss' },
            severity:     { type: 'string', enum: ['critical','high','medium','low','info'] },
            title:        { type: 'string' },
            cvss_score:   { type: 'number', minimum: 0, maximum: 10, nullable: true },
            cwe_id:       { type: 'string', example: 'CWE-79', nullable: true },
            raw_evidence: { type: 'object' },
            analysis:     {
              type: 'object', nullable: true,
              properties: {
                explanation:       { type: 'string' },
                root_cause:        { type: 'string' },
                real_world_impact: { type: 'string' },
                remediation_plan:  { type: 'string' },
                code_fix:          { type: 'object', nullable: true },
                confidence:        { type: 'number', minimum: 0, maximum: 1 },
              },
            },
          },
        },
        Error: {
          type: 'object',
          properties: {
            error:   { type: 'string' },
            code:    { type: 'string', nullable: true },
            details: { type: 'object', nullable: true },
          },
        },
        AuthResponse: {
          type: 'object',
          properties: {
            user:         { '$ref': '#/components/schemas/User' },
            accessToken:  { type: 'string' },
            refreshToken: { type: 'string' },
            expiresIn:    { type: 'integer', example: 3600 },
          },
        },
      },
    },
    security: [{ BearerAuth: [] }],
    tags: [
      { name: 'Auth',           description: 'Autentifikatsiya va foydalanuvchi boshqaruvi' },
      { name: 'Scans',          description: 'Xavfsizlik skanerlari' },
      { name: 'Vulnerabilities', description: 'Topilgan zaifliklar' },
      { name: 'Reports',        description: 'Skan hisobotlari' },
      { name: 'Proxy',          description: 'MITM proxy skan' },
      { name: 'GitHub',         description: 'GitHub repo skan' },
      { name: 'Pentest',        description: 'Maqsadli pentest rejimi' },
      { name: 'Integrations',   description: 'Jira, GitHub Issues integratsiyalar' },
      { name: 'Settings',       description: 'Foydalanuvchi sozlamalari' },
    ],
  },
  apis: ['./src/api/routes/*.ts'],
};

export const swaggerSpec = swaggerJsdoc(options);
