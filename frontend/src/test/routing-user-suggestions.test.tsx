import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';

import RuleFormModal, { type RoutingRule } from '@/pages/xray/routing/RuleFormModal';
import { HttpUtil, Msg } from '@/utils';
import { renderWithProviders } from './test-utils';

function renderRule(rule: RoutingRule | null = null, shared = false) {
  const onConfirm = vi.fn();
  renderWithProviders(
    <RuleFormModal
      open
      rule={rule}
      shared={shared}
      inboundTags={[]}
      outboundTags={['direct']}
      balancerTags={[]}
      onClose={vi.fn()}
      onConfirm={onConfirm}
    />,
  );
  return { onConfirm };
}

afterEach(() => vi.restoreAllMocks());

it('loads the LucX client picker and writes a selected email into routing.user', async () => {
  const get = vi.spyOn(HttpUtil, 'get').mockImplementation(async (url) => {
    if (url === '/panel/api/clients/routingSuggestions') {
      return new Msg(true, '', {
        clients: [{ email: 'saved@test', allowedIPs: '', inboundIds: [1] }],
      });
    }
    if (url === '/panel/api/inbounds/options') {
      return new Msg(true, '', [{ id: 1, protocol: 'vless', tag: 'in-1' }]);
    }
    return new Msg(true, '', []);
  });
  const { onConfirm } = renderRule();
  await waitFor(() =>
    expect(get.mock.calls.some(([url]) => url === '/panel/api/clients/routingSuggestions')).toBe(
      true,
    ),
  );
  const picker = await screen.findByRole('combobox', { name: /User/ });
  fireEvent.mouseDown(picker);
  fireEvent.click(await screen.findByText('saved@test · vless'));
  fireEvent.change(screen.getByPlaceholderText('google.com, geosite:cn'), {
    target: { value: 'example.com' },
  });
  const outboundSelect = screen.getByRole('combobox', { name: 'Outbound tag' });
  fireEvent.mouseDown(outboundSelect);
  fireEvent.click(screen.getByText('direct', { selector: '.ant-select-item-option-content' }));
  fireEvent.click(screen.getByRole('button', { name: 'Create' }));
  await waitFor(() =>
    expect(onConfirm).toHaveBeenCalledWith(expect.objectContaining({ user: ['saved@test'] })),
  );
});

it('keeps a saved user when the client list cannot be loaded', async () => {
  vi.spyOn(HttpUtil, 'get').mockImplementation(async (url) =>
    url === '/panel/api/clients/routingSuggestions'
      ? new Msg(false, 'offline')
      : new Msg(true, '', []),
  );
  const { onConfirm } = renderRule({ user: 'saved@test', outboundTag: 'direct' });
  fireEvent.change(screen.getByPlaceholderText('google.com, geosite:cn'), {
    target: { value: 'example.com' },
  });
  fireEvent.click(screen.getByRole('button', { name: 'Save Changes' }));
  await waitFor(() => expect(onConfirm).toHaveBeenCalledTimes(1));
  const saved = onConfirm.mock.calls[0]![0] as { user?: string | string[] };
  expect(Array.isArray(saved.user) ? saved.user : [saved.user]).toEqual(['saved@test']);
});

it('routes typed non-@ username to user, maps amneziawg to sourceIP, and hides Naive in: tags in shared mode', async () => {
  vi.spyOn(HttpUtil, 'get').mockImplementation(async (url) => {
    if (url === '/panel/api/clients/routingSuggestions') {
      return new Msg(true, '', {
        clients: [
          { email: 'awg-user', allowedIPs: '10.8.0.2/32', inboundIds: [1] },
          { email: 'naive-user', allowedIPs: '', inboundIds: [2] },
        ],
      });
    }
    if (url === '/panel/api/inbounds/options') {
      return new Msg(true, '', [
        { id: 1, protocol: 'amneziawg', tag: 'in-amneziawg' },
        { id: 2, protocol: 'naive', tag: 'in-naive' },
      ]);
    }
    return new Msg(true, '', []);
  });

  const { onConfirm } = renderRule(null, true);
  const picker = await screen.findByRole('combobox', { name: /User/ });
  fireEvent.mouseDown(picker);

  // amneziawg client must appear as an AWG sourceIP option, while Naive in:<tag> is hidden in shared mode.
  const awgOpt = await screen.findByText('awg-user · AWG · 10.8.0.2/32');
  expect(screen.queryByText('naive-user · Naive · in-naive')).toBeNull();
  fireEvent.click(awgOpt);

  // Typing a non-@ username into the tags Select must map to user, not sourceIP.
  fireEvent.mouseDown(picker);
  fireEvent.change(picker, { target: { value: 'alice' } });
  fireEvent.keyDown(picker, { key: 'Enter', code: 'Enter', keyCode: 13, which: 13 });

  fireEvent.change(screen.getByPlaceholderText('google.com, geosite:cn'), {
    target: { value: 'example.com' },
  });
  fireEvent.change(screen.getByRole('combobox', { name: 'Outbound tag' }), {
    target: { value: 'direct' },
  });
  fireEvent.click(screen.getByRole('button', { name: 'Create' }));
  await waitFor(() =>
    expect(onConfirm).toHaveBeenCalledWith(
      expect.objectContaining({
        user: ['alice'],
        sourceIP: ['10.8.0.2/32'],
      }),
    ),
  );
});
