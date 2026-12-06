// @vitest-environment jsdom
import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { NetworkSimulatorWorkbench } from '@/components/sandbox/NetworkSimulatorWorkbench';

vi.mock('@/services/apiClient', () => ({
  apiClient: {
    publishCustomScenario: vi.fn(),
  },
}));

describe('NetworkSimulatorWorkbench Layout Presets & Maximize Mode', () => {
  it('displays active Layout Preset label, updates on selection, and preserves layout controls in Maximize mode', () => {
    const { container } = render(
      <MemoryRouter>
        <NetworkSimulatorWorkbench />
      </MemoryRouter>
    );

    const layoutBtn = screen.getByRole('button', { name: /layout presets/i });
    expect(layoutBtn.textContent).toContain('Layout: Default Split');

    // Open crisp popover and select Focus Canvas
    fireEvent.click(layoutBtn);
    fireEvent.click(screen.getByText('Focus Canvas'));
    expect(layoutBtn.textContent).toContain('Layout: Focus Canvas');

    // Enter Maximize mode
    const maxBtn = screen.getByRole('button', { name: /maximize workspace/i });
    fireEvent.click(maxBtn);

    const rootDiv = container.firstElementChild as HTMLElement;
    expect(rootDiv.className).toContain('fixed inset-0 z-50 w-screen h-screen');
    expect(screen.getByRole('button', { name: /restore \/ exit maximize/i })).toBeTruthy();

    // Restore Panels pill appears when panels are collapsed in Maximize mode
    const restorePanelsBtn = screen.getByRole('button', { name: /restore panels/i });
    fireEvent.click(restorePanelsBtn);
    expect(layoutBtn.textContent).toContain('Layout: Default Split');

    // Exit Maximize cleanly
    fireEvent.click(screen.getByRole('button', { name: /restore \/ exit maximize/i }));
    expect(rootDiv.className).not.toContain('fixed inset-0');
  });
});
