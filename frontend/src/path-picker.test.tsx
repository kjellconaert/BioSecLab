import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from './App';
import { createFetchMock, jsonResponse, type MockRoute } from './test/fixtures';

function renderAt(hash: string, routes: MockRoute[]) {
  window.location.hash = hash;
  const fetchMock = createFetchMock(routes);
  vi.stubGlobal('fetch', fetchMock);
  render(<App />);
  return fetchMock;
}

beforeEach(() => {
  window.localStorage.clear();
  window.location.hash = '';
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('Native path picker buttons', () => {
  it('fills the artifact path from the backend file dialog', async () => {
    const user = userEvent.setup();
    const fetchMock = renderAt('#/artifacts', [
      {
        method: 'GET',
        path: '/api/v1/artifacts',
        handler: () => jsonResponse([]),
      },
      {
        method: 'POST',
        path: '/api/v1/system/select-path',
        handler: () =>
          jsonResponse({ selected: true, kind: 'file', path: 'C:\\data\\sample.fastq' }),
      },
    ]);

    const input = await screen.findByLabelText(/local file path/i);
    await user.click(screen.getByRole('button', { name: /choose file/i }));

    await waitFor(() => expect(input).toHaveValue('C:\\data\\sample.fastq'));
    const pickerCall = fetchMock.mock.calls.find(([input]) =>
      String(input).includes('/api/v1/system/select-path'),
    );
    expect(pickerCall).toBeDefined();
    expect(JSON.parse(String(pickerCall?.[1]?.body))).toEqual({ kind: 'file' });
  });

  it('does not change the path when the dialog is cancelled', async () => {
    const user = userEvent.setup();
    renderAt('#/artifacts', [
      {
        method: 'GET',
        path: '/api/v1/artifacts',
        handler: () => jsonResponse([]),
      },
      {
        method: 'POST',
        path: '/api/v1/system/select-path',
        handler: () => jsonResponse({ selected: false, kind: 'file', path: null }),
      },
    ]);

    const input = await screen.findByLabelText(/local file path/i);
    await user.type(input, 'manual.fastq');
    await user.click(screen.getByRole('button', { name: /choose file/i }));

    await waitFor(() =>
      expect(screen.getByRole('button', { name: /choose file/i })).not.toBeDisabled(),
    );
    expect(input).toHaveValue('manual.fastq');
  });

  it('shows a readable message and keeps manual entry when the dialog is unavailable', async () => {
    const user = userEvent.setup();
    renderAt('#/artifacts', [
      {
        method: 'GET',
        path: '/api/v1/artifacts',
        handler: () => jsonResponse([]),
      },
      {
        method: 'POST',
        path: '/api/v1/system/select-path',
        handler: () =>
          jsonResponse(
            {
              schema_version: '1.0',
              error: {
                code: 'FILE_DIALOG_UNAVAILABLE',
                message: 'No graphical display is available. Enter the path manually.',
              },
            },
            400,
          ),
      },
    ]);

    const input = await screen.findByLabelText(/local file path/i);
    await user.click(screen.getByRole('button', { name: /choose file/i }));

    expect(await screen.findByRole('alert')).toHaveTextContent(
      'No graphical display is available. Enter the path manually.',
    );
    await user.type(input, 'manual.fastq');
    expect(input).toHaveValue('manual.fastq');
  });

  it('requests a folder dialog on the workflow page', async () => {
    const user = userEvent.setup();
    const fetchMock = renderAt('#/workflows', [
      {
        method: 'GET',
        path: '/api/v1/workflows',
        handler: () => jsonResponse([]),
      },
      {
        method: 'POST',
        path: '/api/v1/system/select-path',
        handler: () =>
          jsonResponse({ selected: true, kind: 'directory', path: '/data/workflow_run' }),
      },
    ]);

    const input = await screen.findByLabelText(/run directory or evidence file path/i);
    await user.click(screen.getByRole('button', { name: /choose folder/i }));

    await waitFor(() => expect(input).toHaveValue('/data/workflow_run'));
    const pickerCall = fetchMock.mock.calls.find(([input]) =>
      String(input).includes('/api/v1/system/select-path'),
    );
    expect(JSON.parse(String(pickerCall?.[1]?.body))).toEqual({ kind: 'directory' });
  });

  it('requests a file dialog on the Gate page', async () => {
    const user = userEvent.setup();
    const fetchMock = renderAt('#/gate', [
      {
        method: 'GET',
        path: '/api/v1/gate/intakes',
        handler: () => jsonResponse([]),
      },
      {
        method: 'POST',
        path: '/api/v1/system/select-path',
        handler: () => jsonResponse({ selected: true, kind: 'file', path: 'C:\\data\\gate.fastq' }),
      },
    ]);

    const input = await screen.findByLabelText(/local file path/i);
    await user.click(screen.getByRole('button', { name: /choose file/i }));

    await waitFor(() => expect(input).toHaveValue('C:\\data\\gate.fastq'));
    const pickerCall = fetchMock.mock.calls.find(([input]) =>
      String(input).includes('/api/v1/system/select-path'),
    );
    expect(pickerCall).toBeDefined();
    expect(JSON.parse(String(pickerCall?.[1]?.body))).toEqual({ kind: 'file' });
  });
});
