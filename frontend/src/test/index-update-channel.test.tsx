import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';

import IndexPage from '@/pages/index/IndexPage';
import { renderWithProviders } from './test-utils';

const { get, post } = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn() }));

vi.mock('@/layouts/AppSidebar', () => ({ default: () => null }));
vi.mock('@/components/sponsor/SponsorSlot', () => ({ default: () => null }));
vi.mock('@/components/viz', async (importOriginal) => {
  const original = await importOriginal<typeof import('@/components/viz')>();
  return { ...original, Sparkline: () => null };
});
vi.mock('@/api/queries/useStatusQuery', async () => {
  const { Status } = await import('@/models/status');
  const status = new Status({ cpu: 12, mem: { current: 10, total: 100 } });
  return { useStatusQuery: () => ({ status, fetched: true, fetchError: '', refresh: vi.fn() }) };
});
vi.mock('@/utils', async (importOriginal) => {
  const original = await importOriginal<typeof import('@/utils')>();
  return { ...original, HttpUtil: { get, post } };
});

beforeEach(() => {
  vi.stubGlobal('X_UI_BASE_PATH', '/test/');
  vi.stubGlobal('X_UI_CUR_VER', '3.13.0');
  get.mockReset();
  post.mockReset();
  post.mockImplementation(async (path: string) => {
    if (path.includes('/setting/defaultSettings')) {
      return { success: true, obj: { accessLogEnable: false, devChannelEnable: true } };
    }
    return { success: true, obj: {} };
  });
  get.mockImplementation(async (path: string) => {
    if (path.includes('/server/getPanelUpdateInfo')) {
      return {
        success: true,
        obj: {
          channel: 'dev',
          currentVersion: '3.13.0',
          latestVersion: '3.13.0',
          updateAvailable: false,
        },
      };
    }
    if (path.includes('/server/getPanelReleaseNotes')) {
      return { success: true, obj: { notes: [], hasMore: false } };
    }
    return { success: true, obj: [] };
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it('loads the saved update channel into the panel update modal', async () => {
  renderWithProviders(<IndexPage />);

  await waitFor(() => {
    expect(post).toHaveBeenCalledWith('/panel/api/setting/defaultSettings');
  });

  fireEvent.click(screen.getByRole('button', { name: 'v3.13.0' }));

  const channel = await screen.findByRole('switch', { name: 'Dev channel' });
  expect(channel.getAttribute('aria-checked')).toBe('true');

  fireEvent.click(channel);
  await waitFor(() => {
    expect(post).toHaveBeenCalledWith('/panel/api/server/setUpdateChannel', { dev: false });
  });
});
