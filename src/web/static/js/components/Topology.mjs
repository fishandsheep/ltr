import { html } from '../lib.mjs';
import { t } from '../i18n.mjs';
import { formatRate } from '../lib.mjs';

/**
 * Signal-rail topology: local service → ltr client → relay → visitors.
 * Packets animate while traffic flows; `prefers-reduced-motion` swaps the
 * animation for static arrows (CSS). Vertical layout below 640px (CSS).
 */
export function Topology({ tunnel, rateIn, rateOut, localLinkable = true }) {
  const stats = tunnel.stats || { active_connections: 0, bytes_in: 0, bytes_out: 0 };
  const live = rateIn > 0 || rateOut > 0;

  // The console fingerprints the forwarded service when the tunnel starts
  // (and again on the detect action). Only browser-openable protocols get a
  // link (with the right scheme); ssh/tcp and undetected services render as
  // inert text so clicks never dead-end.
  const proto = tunnel.service_proto || null;
  const scheme = proto === 'https' ? 'https' : 'http';
  const linkable = proto === 'http' || proto === 'https';
  const protoBadge = proto ? html`<span class="topo-proto">${proto.toUpperCase()}</span>` : null;

  // Bracket IPv6 literals so the host stays a valid URL authority.
  const urlHost = (host) =>
    host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;

  // Endpoint boxes open the service in a new tab when the protocol is
  // http/https; everything else stays inert.
  const endpoint = (host, port, openable) => {
    const address = `${host}:${port}`;
    return linkable && openable
      ? html`<a class="topo-box topo-link" href=${`${scheme}://${urlHost(host)}:${port}`}
          target="_blank" rel="noopener noreferrer"
          title=${t('topo.openTab')}>${address}${protoBadge}</a>`
      : html`<span class="topo-box">${address}${protoBadge}</span>`;
  };

  return html`
    <div class="topo" data-live=${live ? 'on' : 'off'} role="img"
      aria-label=${t('topo.title')}>
      <span class="topo-title">${t('topo.title')}</span>

      <div class="topo-rail">
        <div class="topo-node">
          ${endpoint(tunnel.config.local_host, tunnel.config.local_port, localLinkable)}
          <span class="topo-cap">${t('topo.local')}</span>
        </div>
        <div class="topo-seg">
          <span class="topo-line ${live ? 'live' : ''}"></span>
          <span class="topo-seg-meta">
            <span>${t('topo.request')}</span>
            <span>${t('topo.response')}</span>
          </span>
        </div>
        <div class="topo-node">
          <span class="topo-box topo-box-client">ltr</span>
          <span class="topo-cap">${t('topo.client')} · ${t('card.tls')}</span>
        </div>
        <div class="topo-seg">
          <span class="topo-line ${live ? 'live' : ''}"><span class="packet p1"></span></span>
          <span class="topo-seg-meta">
            <span>${t('topo.in', { rate: formatRate(rateIn) })}</span>
            <span>${t('topo.out', { rate: formatRate(rateOut) })}</span>
          </span>
        </div>
        <div class="topo-node">
          ${tunnel.remote_port
            ? endpoint(tunnel.config.to, tunnel.remote_port, true)
            : html`<span class="topo-box">${t('topo.assigning')}</span>`}
          <span class="topo-cap">${t('topo.relay')}</span>
        </div>
        <div class="topo-seg">
          <span class="topo-line ${live ? 'live' : ''}"><span class="packet p2"></span></span>
          <span class="topo-seg-meta">
            <span>${t('card.connections', { n: stats.active_connections })}</span>
            <span>${t('topo.idle')}</span>
          </span>
        </div>
        <div class="topo-node topo-node-end">
          <span class="topo-box topo-box-port">${t('topo.visitor')}
            ${stats.active_connections > 0
              ? t('topo.visitors', { n: stats.active_connections })
              : ''}</span>
        </div>
      </div>
    </div>
  `;
}
