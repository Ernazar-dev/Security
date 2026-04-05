import axios from "axios";
import { DiscoveredPage } from "../../discovery/crawler";
import { CreateVulnerabilityInput } from "../../../db/models/vulnerability";
import { Scanner } from "../scannerRegistry";

// Common redirect parameter names
const REDIRECT_PARAMS = [
  "redirect",
  "redirect_uri",
  "redirect_url",
  "return",
  "returnUrl",
  "return_url",
  "next",
  "url",
  "goto",
  "destination",
  "dest",
  "target",
  "redir",
  "ref",
  "referer",
  "referrer",
  "forward",
  "location",
  "link",
  "callback",
  "continue",
  "to",
  "from",
];

// External domains to test with
const EVIL_URLS = [
  "https://example.com/openredirect-test",
  "//example.com",
  "/\\example.com",
];

export const openRedirectScanner: Scanner = {
  name: "open-redirect",

  async run(page: DiscoveredPage): Promise<CreateVulnerabilityInput[]> {
    const findings: CreateVulnerabilityInput[] = [];
    const tested = new Set<string>();

    // Test query params that look like redirect params
    const redirectParams = page.params.filter((p) =>
      REDIRECT_PARAMS.some((r) =>
        p.name.toLowerCase().includes(r.toLowerCase()),
      ),
    );

    for (const param of redirectParams) {
      for (const evilUrl of EVIL_URLS.slice(0, 2)) {
        const key = `${page.url}:${param.name}`;
        if (tested.has(key)) continue;
        tested.add(key);

        try {
          const url = new URL(page.url);
          url.searchParams.set(param.name, evilUrl);

          const response = await axios.get(url.toString(), {
            timeout: 8_000,
            maxRedirects: 0,
            validateStatus: (s) => s < 500,
            headers: { "User-Agent": "SecurityCopilot-Scanner/1.0" },
          });

          const location = response.headers["location"] ?? "";
          const isRedirect = response.status >= 300 && response.status < 400;

          const redirectsToOurPayload =
            location.includes("example.com/openredirect-test") ||
            (location.startsWith("//") && location.includes("example.com")) ||
            location.startsWith("/\\");

          if (isRedirect && redirectsToOurPayload) {
            findings.push({
              scanId: "",
              type: "open-redirect",
              severity: "medium",
              title: `Open redirect in parameter "${param.name}"`,
              rawEvidence: {
                url: url.toString(),
                parameter: param.name,
                payload: evilUrl,
                statusCode: response.status,
                locationHeader: location,
              },
              cvssScore: 6.1,
              cweId: "CWE-601",
            });
            break;
          }
        } catch {
          /* skip */
        }
      }
    }

    // Also test form action redirects
    for (const form of page.forms) {
      const redirectInput = form.inputs.find((i) =>
        REDIRECT_PARAMS.some((r) =>
          i.name.toLowerCase().includes(r.toLowerCase()),
        ),
      );
      if (!redirectInput) continue;

      try {
        const formData: Record<string, string> = {};
        form.inputs.forEach((i) => {
          formData[i.name] = "test";
        });
        formData[redirectInput.name] = "https://evil.com";

        const response = await axios({
          method: form.method.toLowerCase() as "get" | "post",
          url: form.action,
          ...(form.method === "GET"
            ? { params: formData }
            : { data: new URLSearchParams(formData).toString() }),
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": "SecurityCopilot-Scanner/1.0",
          },
          timeout: 8_000,
          maxRedirects: 0,
          validateStatus: (s) => s < 500,
        });

        const location = response.headers["location"] ?? "";
        if (
          response.status >= 300 &&
          response.status < 400 &&
          location.includes("evil.com")
        ) {
          findings.push({
            scanId: "",
            type: "open-redirect",
            severity: "medium",
            title: `Open redirect in form field "${redirectInput.name}"`,
            rawEvidence: {
              formAction: form.action,
              formMethod: form.method,
              parameter: redirectInput.name,
              payload: "https://evil.com",
              statusCode: response.status,
              locationHeader: location,
            },
            cvssScore: 6.1,
            cweId: "CWE-601",
          });
        }
      } catch {
        /* skip */
      }
    }

    return findings;
  },
};
