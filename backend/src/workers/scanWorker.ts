import "dotenv/config";
import { scanQueue, reportQueue } from "../queue/queues";
import { ScanModel } from "../db/models/scan";
import { UserModel } from "../db/models/user";
import {
  VulnerabilityModel,
  CreateVulnerabilityInput,
} from "../db/models/vulnerability";
import { ScanManager } from "../modules/orchestrator/scanManager";
import { DiscoveryEngine } from "../modules/discovery/crawler";
import { SpaExtractor } from "../modules/discovery/spaExtractor";
import { NucleiScanner } from "../modules/scanner/nuclei/nucleiScanner";
import { AttackSurfaceModel } from "../modules/discovery/attackSurface";
import { InteractionEngine } from "../modules/interaction/playwrightDriver";
import { VulnerabilityScanner } from "../modules/scanner/scannerRegistry";
import { AIReasoner } from "../modules/ai/reasoner";
import { ReportBuilder } from "../modules/reporter/reportBuilder";
import { queueLogger } from "../config/logger";
import { AuthSessionManager } from "../modules/scanner/auth/sessionManager";
import { decryptCredentials } from "../utils/crypto";
import { ensureCallbackServer } from "../modules/callback/callbackServer";
import { scoreFindings } from "../modules/scanner/confidence/confidenceScorer";

queueLogger.info("Scan worker started, waiting for jobs...");

// OOB callback server — SSRF, XXE, Blind XSS uchun
ensureCallbackServer()
  .then((url) => queueLogger.info({ url }, "Callback server ready"))
  .catch((err) => queueLogger.warn({ err }, "Callback server unavailable"));

const CONCURRENCY = parseInt(process.env.WORKER_CONCURRENCY ?? "1", 10);
queueLogger.info({ concurrency: CONCURRENCY }, "Worker concurrency set");

scanQueue.process(CONCURRENCY, async (job) => {
  const { scanId } = job.data;
  const sm = new ScanManager(scanId, job.data.userId ?? "");

  try {
    const scan = await ScanModel.findById(scanId);
    if (!scan) throw new Error(`Scan ${scanId} not found`);
    if (!scan.target_url) throw new Error("No target URL");

    queueLogger.info({ scanId, url: scan.target_url }, "Scan started");

    // ── Phase 1: Discovery ───────────────────────────────────────────────────
    await sm.setPhase("discovering");
    job.progress(10);
    const surface = await DiscoveryEngine.run(scan.target_url, {
      maxDepth: scan.config?.maxDepth ?? 3,
      maxPages: scan.config?.maxPages ?? 50,
    });
    await AttackSurfaceModel.saveFromCrawl(scanId, surface);
    if (surface.apiEndpoints?.length > 0) {
      await AttackSurfaceModel.saveApiEndpoints(scanId, surface.apiEndpoints);
    }
    queueLogger.info({ scanId, pages: surface.pages.length }, "Discovery done");

    // ── Phase 1.5: SPA Extraction — JS rendered content
    if (scan.target_url) {
      try {
        const spaData = await SpaExtractor.extract(scan.target_url, 2000);
        if (spaData.framework) {
          queueLogger.info(
            { scanId, framework: spaData.framework },
            "SPA framework detected",
          );
        }
        for (const ep of spaData.endpoints.slice(0, 30)) {
          if (!surface.pages.find((p) => p.url === ep.url)) {
            surface.pages.push({
              url: ep.url,
              title: `API: ${ep.method} ${ep.url.split("/").slice(-2).join("/")}`,
              statusCode: 200,
              links: [],
              forms: [],
              cookies: [],
              headers: {},
              authRequired: ep.isAuth,
              networkRequests: [],
              params: ep.params.map((p) => ({
                name: p,
                source: "query" as const,
                type: "string",
                value: "",
              })),
            });
          }
        }
      } catch (err) {
        queueLogger.warn({ scanId, err }, "SPA extraction failed — continuing");
      }
    }

    // ── Phase 2: Interaction ─────────────────────────────────────────────────
    await sm.setPhase("interacting");
    job.progress(22);
    await InteractionEngine.augment(surface.pages, scan.config?.credentials);

    // ── Phase 3: Nuclei Scan (asosiy engine) ────────────────────────────────
    await sm.setPhase("scanning");
    job.progress(30);

    // Nuclei mavjud bo'lsa va config da yoqilgan bo'lsa — asosiy scanner
    const useNuclei = (scan.config as any)?.useNuclei !== false; // default: true
    let nucleiFindings: CreateVulnerabilityInput[] = [];
    if (NucleiScanner.isAvailable() && useNuclei) {
      job.progress(32);
      queueLogger.info({ scanId }, "Nuclei scan starting...");
      try {
        nucleiFindings = await NucleiScanner.scan(scan.target_url!, {
          scanId,
          severity: ["critical", "high", "medium", "low"],
          timeout: 180,
          rateLimit: 30,
        });
        queueLogger.info(
          { scanId, found: nucleiFindings.length },
          "Nuclei scan done",
        );
      } catch (err) {
        queueLogger.warn(
          { scanId, err },
          "Nuclei failed — fallback to custom scanners",
        );
      }
    } else {
      queueLogger.info(
        { scanId },
        "Nuclei not available — using custom scanners",
      );
    }
    job.progress(50);

    const cfg = (scan.config ?? {}) as Record<string, any>;

    // Enabled scanners
    const enabledScanners: string[] = [];
    if (cfg.scanXss !== false) enabledScanners.push("reflected-xss");
    if (cfg.scanSqli !== false) enabledScanners.push("sql-injection");
    if (cfg.scanHeaders !== false) enabledScanners.push("security-headers");
    if (cfg.scanCookies !== false) enabledScanners.push("cookie-flags");
    if (cfg.scanIdor !== false) enabledScanners.push("idor");
    if (cfg.scanJs !== false) enabledScanners.push("js-bundle");
    if (cfg.scanRateLimit !== false) enabledScanners.push("rate-limit");
    if (cfg.scanSsrf !== false) enabledScanners.push("ssrf");
    if (cfg.scanTraversal !== false) enabledScanners.push("path-traversal");
    if (cfg.scanStoredXss !== false) enabledScanners.push("stored-xss");
    if (cfg.scanXxe === true) enabledScanners.push("xxe"); // default off (sekin)
    enabledScanners.push("cors", "sensitive-data", "open-redirect");
    if (cfg.scanGraphql !== false) enabledScanners.push("graphql");
    if (cfg.scanJwt !== false) enabledScanners.push("jwt");
    if (cfg.scanSsti !== false) enabledScanners.push("ssti");
    if (cfg.scanProto !== false) enabledScanners.push("prototype-pollution");
    if (cfg.scanBizLogic !== false) enabledScanners.push("business-logic");
    if (cfg.scanSubdomain !== false) enabledScanners.push("subdomain-takeover");
    if (cfg.scanSmuggling !== false) enabledScanners.push("request-smuggling");

    // Auth session
    // Credentials eshifrlash — DB dan o'qilganda shifrlangan bo'ladi
    const decryptedCfg = decryptCredentials(cfg);
    let authConfig: Record<string, any> = { scanId };
    if (
      decryptedCfg.credentials?.username &&
      decryptedCfg.credentials?.password
    ) {
      const session = await AuthSessionManager.login(
        scan.target_url!,
        decryptedCfg.credentials,
      );
      if (session.loggedIn) {
        authConfig = { ...AuthSessionManager.toAxiosConfig(session), scanId };
        queueLogger.info(
          { scanId, role: "user", cookies: session.cookies.length },
          "Auth session ready",
        );
      }
    }

    const rawFindings = await VulnerabilityScanner.runAll(
      surface.pages,
      scanId,
      enabledScanners,
      authConfig,
    );

    // Confidence scoring
    const scoredFindings = scoreFindings(rawFindings).map((f) => ({
      ...f,
      rawEvidence: {
        ...((f.rawEvidence ?? {}) as object),
        confidence: f.confidence,
        confidenceLevel: f.confidenceLevel,
        confidenceFactors: f.confidenceFactors,
      },
    }));

    // Nuclei + custom scanner natijalarini birlashtirish
    const MIN_CONFIDENCE = 70;
    const filtered = scoredFindings.filter(
      (f) => f.confidence >= MIN_CONFIDENCE,
    );

    // Duplicate filter
    const seen = new Set<string>();
    const deduplicated = filtered.filter((f) => {
      const evidence = (f.rawEvidence as any) ?? {};
      // Site-level findings (headers, cors, smuggling) — host bo'yicha dedup
      // Page-level findings — URL + parameter bo'yicha dedup
      const siteLevelTypes = new Set(['misconfigured-headers', 'cors-misconfiguration', 'request-smuggling']);
      let dedupKey: string;
      if (siteLevelTypes.has(f.type)) {
        try {
          const u = new URL(evidence.url as string ?? '');
          dedupKey = `${f.type}::${u.host}`;
        } catch {
          dedupKey = `${f.type}::${evidence.url ?? 'unknown'}`;
        }
      } else {
        dedupKey = `${f.type}::${evidence.url ?? evidence.formAction ?? evidence.originalUrl ?? 'unknown'}::${evidence.parameter ?? evidence.pattern ?? ''}`;
      }
      const key = dedupKey;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });

    // Nuclei topilmalarini custom bilan birlashtirish
    // Nuclei topganni custom ham topgan bo'lsa — nuclei ustunlik qiladi (aniqroq)
    const nucleiKeys = new Set(
      nucleiFindings.map(
        (f) => `${(f.rawEvidence as any)?.matchedAt ?? f.scanId}`,
      ),
    );
    const customOnly = deduplicated.filter((f) => {
      // Security headers va cookies — custom saqlaymiz (nuclei topmasligi mumkin)
      const keepTypes = [
        "misconfigured-headers",
        "insecure-cookie",
        "cors-misconfiguration",
      ];
      if (keepTypes.includes(f.type)) return true;
      return true;
    });

    const allFindings = [...nucleiFindings, ...customOnly];

    queueLogger.info(
      {
        scanId,
        nuclei: nucleiFindings.length,
        custom: customOnly.length,
        total: allFindings.length,
      },
      "All findings merged",
    );

    let savedVulns: { id: string; severity: string; type: string }[] = [];
    if (allFindings.length > 0) {
      savedVulns = (await VulnerabilityModel.createMany(allFindings)) as any;
    }
    job.progress(60);

    // ── Phase 4: AI Analysis — parallel batch, NO polling ───────────────────
    await sm.setPhase("analyzing");
    job.progress(68);

    // User AI mode va kalitini olish
    const [userApiKey, userRecord] = await Promise.all([
      UserModel.getAnthropicKey(scan.user_id!).catch(() => null),
      UserModel.findById(scan.user_id!).catch(() => null),
    ]);
    const aiMode = userRecord?.ai_mode ?? "free";
    if (userApiKey) {
      queueLogger.info({ scanId }, "Using user-provided Anthropic API key");
    }

    // free rejimda AI tahlil yo'q
    if (aiMode === "free") {
      queueLogger.info({ scanId }, "Free mode — skipping AI analysis");
      await sm.setPhase("reporting");
      job.progress(90);
    } else if (savedVulns.length > 0) {
      // Fetch full vuln objects for AI
      const vulnObjects = await VulnerabilityModel.findByScanId(scanId);

      const total = vulnObjects.length;
      let done = 0;

      // Parallel batch — 5 tadan bir vaqtda, progress real-time yangilanadi
      const results = await AIReasoner.analyzeBatch(
        vulnObjects,
        5, // concurrency
        (completed, _total) => {
          done = completed;
          // Progress: 68% dan 88% gacha
          const aiProgress = 68 + Math.round((done / total) * 20);
          job.progress(Math.min(aiProgress, 88));
          queueLogger.debug({ scanId, done, total }, "AI batch progress");
        },
        userApiKey,
        aiMode,
      );

      // Save all results — xato bo'lsa ham scan to'xtatmaymiz
      let savedCount = 0;
      await Promise.all(
        Array.from(results.entries()).map(([vulnId, analysis]) =>
          VulnerabilityModel.saveAnalysis(vulnId, analysis as any)
            .then(() => {
              savedCount++;
            })
            .catch((err) =>
              queueLogger.warn({ vulnId, err }, "Failed to save AI analysis"),
            ),
        ),
      );

      const cached = Array.from(results.values()).filter(
        (r) => r.cached,
      ).length;
      const fallbacks = Array.from(results.values()).filter((r) =>
        r.model_used.includes("fallback"),
      ).length;
      queueLogger.info(
        { scanId, total, cached, fallbacks, saved: savedCount },
        "AI analysis done",
      );
    }

    // ── Phase 5: Report ──────────────────────────────────────────────────────
    await sm.setPhase("reporting");
    job.progress(92);

    await ReportBuilder.generate(scanId);

    await sm.setPhase("done");
    job.progress(100);

    // WebSocket orqali tugash event + notification trigger
    const vulnCounts = await VulnerabilityModel.countBySeverity(scanId).catch(
      () => ({ critical: 0, high: 0, medium: 0, low: 0, info: 0 }),
    );
    const targetUrl = scan.target_url ?? "";
    await sm.complete(targetUrl, vulnCounts as any);

    queueLogger.info({ scanId }, "Scan complete ✓");
  } catch (err) {
    await sm.fail(err as Error);
    throw err;
  }
});

// Report Worker
reportQueue.process(async (job) => {
  await ReportBuilder.generate(job.data.scanId).catch((err) => {
    throw err;
  });
});

queueLogger.info("Workers registered");