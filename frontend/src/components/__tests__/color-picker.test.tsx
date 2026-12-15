import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { ColorPicker } from '../color-picker'

describe('ColorPicker', () => {
  it('is a named radio group with one tab stop', () => {
    render(<ColorPicker label="Tag colour" value="#10b981" onChange={vi.fn()} count={4} />)
    const radios = screen.getAllByRole('radio')
    expect(screen.getByRole('radiogroup', { name: 'Tag colour' })).toBeInTheDocument()
    expect(radios).toHaveLength(4)
    expect(screen.getByRole('radio', { name: 'Green' })).toHaveAttribute('aria-checked', 'true')
    expect(radios.filter((r) => r.tabIndex === 0)).toHaveLength(1)
  })

  it('picks with a click and moves with the arrow keys', () => {
    const onChange = vi.fn()
    render(<ColorPicker label="Tag colour" value="#3b82f6" onChange={onChange} count={3} />)
    fireEvent.click(screen.getByRole('radio', { name: 'Violet' }))
    expect(onChange).toHaveBeenLastCalledWith('#8b5cf6')
    fireEvent.keyDown(screen.getByRole('radio', { name: 'Blue' }), { key: 'ArrowLeft' })
    expect(onChange).toHaveBeenLastCalledWith('#10b981') // wraps to the last one
  })
})
