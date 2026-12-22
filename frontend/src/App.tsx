import { useCallback, useEffect, useState } from 'react';
import { api } from './api';
import { DashboardPage } from './pages/DashboardPage';
import { ArtifactsPage } from './pages/ArtifactsPage';
import { WorkflowsPage } from './pages/WorkflowsPage';
import { ChaosPage } from './pages/ChaosPage';
import { GatePage } from './pages/GatePage';
import { JobsPage } from './pages/JobsPage';

type PageKey = 'dashboard' | 'artifacts' | 'workflows' | 'chaos' | 'gate' | 'jobs';

interface Route {
  page: PageKey;
  id: string | null;
}

const NAV_ITEMS: Array<{ page: PageKey; label: string }> = [
  { page: 'dashboard', label: 'Dashboard' },
  { page: 'artifacts', label: 'Artifacts' },
  { page: 'workflows', label: 'Workflows' },
  { page: 'chaos', label: 'Chaos Lab' },
  { page: 'gate', label: 'Gate' },
  { page: 'jobs', label: 'Jobs' },
];

function parseHash(hash: string): Route {
  const clean = hash.replace(/^#\/?/, '');
  const [segment = '', ...rest] = clean.split('/');
  const page = NAV_ITEMS.some((item) => item.page === segment) ? (segment as PageKey) : 'dashboard';
  if (rest.length === 0) {
    return { page, id: null };
  }
  let id: string;
  try {
    id = decodeURIComponent(rest.join('/'));
  } catch {
    id = rest.join('/');
  }
  return { page, id: id || null };
}

type Theme = 'light' | 'dark';
const THEME_KEY = 'bioseclab-theme';

function getInitialTheme(): Theme {
  try {
    const stored = window.localStorage.getItem(THEME_KEY);
    if (stored === 'light' || stored === 'dark') {
      return stored;
    }
  } catch {
    // Storage can be unavailable in privacy modes. Fall back to system preference.
  }
  if (typeof window.matchMedia === 'function') {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  return 'light';
}

type BackendHealth = 'checking' | 'ok' | 'degraded' | 'unreachable';

export default function App() {
  const [route, setRoute] = useState<Route>(() => parseHash(window.location.hash));
  const [theme, setTheme] = useState<Theme>(getInitialTheme);
  const [health, setHealth] = useState<BackendHealth>('checking');

  useEffect(() => {
    const onHashChange = () => setRoute(parseHash(window.location.hash));
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    document.documentElement.style.colorScheme = theme;
    try {
      window.localStorage.setItem(THEME_KEY, theme);
    } catch {
      // Ignore storage write failures; the in-memory theme still applies.
    }
  }, [theme]);

  useEffect(() => {
    document.title = `${NAV_ITEMS.find((item) => item.page === route.page)?.label ?? 'Dashboard'} · BioSecLab`;
  }, [route.page]);

  useEffect(() => {
    const controller = new AbortController();
    api
      .health(controller.signal)
      .then((data) => setHealth(data.status === 'ok' ? 'ok' : 'degraded'))
      .catch((caught: unknown) => {
        if (controller.signal.aborted) {
          return;
        }
        setHealth('unreachable');
        void caught;
      });
    return () => controller.abort();
  }, []);

  const navigate = useCallback((path: string) => {
    const target = path.startsWith('#/') ? path : `#/${path.replace(/^#/, '')}`;
    window.location.hash = target;
    setRoute(parseHash(target));
  }, []);

  const healthLabel: Record<BackendHealth, string> = {
    checking: 'Checking backend…',
    ok: 'Backend connected',
    degraded: 'Backend degraded',
    unreachable: 'Backend unreachable',
  };

  const activeLabel = NAV_ITEMS.find((item) => item.page === route.page)?.label ?? 'Dashboard';

  return (
    <div className="app-shell">
      <a
        className="skip-link"
        href="#main-content"
        onClick={(event) => {
          event.preventDefault();
          const main = document.getElementById('main-content');
          main?.focus();
          main?.scrollIntoView?.();
        }}
      >
        Skip to main content
      </a>
      <header className="topbar">
        <div className="brand-block">
          <a
            className="brand"
            href="#/dashboard"
            onClick={(event) => {
              event.preventDefault();
              navigate('#/dashboard');
            }}
          >
            BioSecLab <span>Scientific Workbench</span>
          </a>
          <p className="brand-note">Local evidence, policy, and synthetic assurance flows</p>
        </div>
        <div className="topbar-actions">
          <span
            className={`health-chip health-${health}`}
            role="status"
            aria-label={`Backend status: ${healthLabel[health]}`}
          >
            <span aria-hidden="true" className="health-dot" />
            {healthLabel[health]}
          </span>
          <button
            type="button"
            className="button secondary theme-toggle"
            onClick={() => setTheme((current) => (current === 'light' ? 'dark' : 'light'))}
            aria-label={`Switch to ${theme === 'light' ? 'dark' : 'light'} theme`}
            aria-pressed={theme === 'dark'}
          >
            <span aria-hidden="true">{theme === 'light' ? '☾' : '☀'}</span>{' '}
            {theme === 'light' ? 'Dark theme' : 'Light theme'}
          </button>
        </div>
      </header>

      <div className="app-frame">
        <nav className="sidebar" aria-label="Primary">
          <ul className="nav-list">
            {NAV_ITEMS.map((item) => (
              <li key={item.page}>
                <a
                  href={`#/${item.page}`}
                  className={route.page === item.page ? 'nav-link active' : 'nav-link'}
                  aria-current={route.page === item.page ? 'page' : undefined}
                  onClick={(event) => {
                    event.preventDefault();
                    navigate(`#/${item.page}`);
                  }}
                >
                  {item.label}
                </a>
              </li>
            ))}
          </ul>
          <div className="sidebar-note">
            <strong>Status semantics</strong>
            <p>
              PASS, WARNING, FAIL, ERROR, NOT_RUN, and NEEDS_REVIEW are separate states. No single
              score is calculated.
            </p>
          </div>
        </nav>

        <main id="main-content" className="content" tabIndex={-1}>
          {health === 'unreachable' && (
            <div role="alert" className="error-panel">
              <p>
                <strong>Backend unreachable.</strong> Start the BioSecLab API server and refresh
                this page. Full data views need the backend service.
              </p>
            </div>
          )}
          {route.page === 'dashboard' && <DashboardPage />}
          {route.page === 'artifacts' && (
            <ArtifactsPage artifactId={route.id} onNavigate={navigate} />
          )}
          {route.page === 'workflows' && (
            <WorkflowsPage workflowRunId={route.id} onNavigate={navigate} />
          )}
          {route.page === 'chaos' && <ChaosPage experimentId={route.id} />}
          {route.page === 'gate' && <GatePage gateId={route.id} onNavigate={navigate} />}
          {route.page === 'jobs' && <JobsPage />}
          <footer className="app-footer">
            <p>
              {activeLabel} · BioSecLab web client. All validation, workflow, policy, and experiment
              logic runs in the backend services.
            </p>
          </footer>
        </main>
      </div>
    </div>
  );
}
