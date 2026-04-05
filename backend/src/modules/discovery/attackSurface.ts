import { query } from '../../db/client';
import { v4 as uuidv4 } from 'uuid';
import { AttackSurface, DiscoveredPage } from './crawler';

export const AttackSurfaceModel = {

  async saveFromCrawl(scanId: string, surface: AttackSurface): Promise<void> {
    if (surface.pages.length === 0) return;

    const values: any[] = [];
    const placeholders = surface.pages.map((page, i) => {
      const b = i * 8;
      values.push(
        uuidv4(), scanId, 'page', page.url, 'GET',
        JSON.stringify(page.params),
        JSON.stringify(page.headers),
        page.authRequired
      );
      return `($${b+1},$${b+2},$${b+3},$${b+4},$${b+5},$${b+6},$${b+7},$${b+8})`;
    });

    await query(
      `INSERT INTO attack_surface
         (id, scan_id, type, url, method, params, headers, auth_required)
       VALUES ${placeholders.join(',')}
       ON CONFLICT DO NOTHING`,
      values
    );

    // Save forms as separate surface entries
    for (const page of surface.pages) {
      for (const form of page.forms) {
        await query(
          `INSERT INTO attack_surface
             (id, scan_id, type, url, method, params, headers, auth_required)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
           ON CONFLICT DO NOTHING`,
          [
            uuidv4(), scanId, 'form',
            form.action, form.method,
            JSON.stringify(form.inputs.map(i => ({ name: i.name, type: i.type, source: 'body' }))),
            '{}', page.authRequired,
          ]
        );
      }
    }
  },

  async findByScan(scanId: string) {
    return query(
      'SELECT * FROM attack_surface WHERE scan_id = $1 ORDER BY type, url',
      [scanId]
    );
  },

  async saveApiEndpoints(scanId: string, endpoints: import('./crawler').ApiEndpoint[]): Promise<void> {
    if (endpoints.length === 0) return;
    for (const ep of endpoints.slice(0, 200)) { // max 200
      try {
        await query(
          `INSERT INTO attack_surface (id, scan_id, type, url, method, params, headers, auth_required)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`,
          [
            (await import('uuid')).v4(), scanId, 'endpoint',
            ep.url, ep.method,
            JSON.stringify(ep.params),
            JSON.stringify(ep.requestHeaders),
            ep.isAuthenticated,
          ]
        );
      } catch { /* skip duplicates */ }
    }
  },
};
