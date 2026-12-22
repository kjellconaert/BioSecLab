import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from './App';
import { createFetchMock, jsonResponse, makeScenario, type MockRoute } from './test/fixtures';

function renderAt(hash: string, routes: MockRoute[]) {
  window.location.hash = hash;
  const fetchMock = createFetchMock(routes);
  vi.stubGlobal('fetch', fetchMock);
  render(<App />);
  return fetchMock;
}

function postCalls(fetchMock: ReturnType<typeof createFetchMock>) {
  return fetchMock.mock.calls.filter(([, init]) => (init?.method ?? 'GET') === 'POST');
}

beforeEach(() => {
  window.localStorage.clear();
  window.location.hash = '';
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('Input validation and error feedback', () => {
  it('shows a clear message and sends nothing for a whitespace-only artifact path', async () => {
    const user = userEvent.setup();
    const fetchMock = renderAt('#/artifacts', [
      {
        method: 'GET',
        path: '/api/v1/artifacts',
        handler: () => jsonResponse([]),
      },
    ]);

    const input = await screen.findByLabelText(/local file path/i);
    await user.type(input, '   ');
    await user.click(screen.getByRole('button', { name: /import into quarantine/i }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Enter a local file path before importing.',
    );
    expect(postCalls(fetchMock)).toHaveLength(0);
  });

  it('rejects an empty Chaos Lab seed without sending a request', async () => {
    const user = userEvent.setup();
    const fetchMock = renderAt('#/chaos', [
      {
        method: 'GET',
        path: '/api/v1/chaos/scenarios',
        handler: () => jsonResponse([makeScenario()]),
      },
      {
        method: 'GET',
        path: '/api/v1/chaos/experiments',
        handler: () => jsonResponse([]),
      },
      {
        method: 'GET',
        path: '/api/v1/chaos/kill-switch',
        handler: () =>
          jsonResponse({
            active: false,
            reason: null,
            activated_at: null,
            file_backed: true,
            fail_closed: true,
          }),
      },
    ]);

    const seedInput = await screen.findByLabelText(/seed/i);
    await user.clear(seedInput);
    await user.click(screen.getByRole('button', { name: /run synthetic experiment/i }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Seed must be a whole number between 0 and 2147483647.',
    );
    expect(postCalls(fetchMock)).toHaveLength(0);
  });

  it('shows FastAPI validation details from the backend as readable errors', async () => {
    const user = userEvent.setup();
    renderAt('#/artifacts', [
      {
        method: 'GET',
        path: '/api/v1/artifacts',
        handler: () => jsonResponse([]),
      },
      {
        method: 'POST',
        path: '/api/v1/artifacts',
        handler: () =>
          jsonResponse(
            {
              detail: [{ loc: ['body', 'path'], msg: 'Field required', type: 'missing' }],
            },
            422,
          ),
      },
    ]);

    const input = await screen.findByLabelText(/local file path/i);
    await user.type(input, '/tmp/sample.bin');
    await user.click(screen.getByRole('button', { name: /import into quarantine/i }));

    const alert = await screen.findByRole('alert');
    await waitFor(() => expect(alert).toHaveTextContent('path: Field required'));
  });

  it('shows a clear error when the backend cannot be reached', async () => {
    renderAt('#/dashboard', [
      {
        method: 'GET',
        path: '/api/v1/dashboard',
        handler: () => {
          throw new TypeError('Failed to fetch');
        },
      },
    ]);

    expect(
      await screen.findByText(
        'Cannot reach the BioSecLab backend. Check that the local server is still running.',
      ),
    ).toBeInTheDocument();
  });
});
