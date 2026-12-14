import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { NoteLinkList } from '../note-link-list'

const items = [
  { id: '1', title: 'Plan', content: '' },
  { id: '2', title: '', content: '' },
]

describe('NoteLinkList', () => {
  it('marks the active row and picks on click', () => {
    const command = vi.fn()
    const onHover = vi.fn()
    render(<NoteLinkList items={items} query="" active={1} onHover={onHover} command={command} />)

    const options = screen.getAllByRole('option')
    expect(options[1]).toHaveAttribute('aria-selected', 'true')
    expect(options[1]).toHaveTextContent('Untitled')

    fireEvent.mouseEnter(options[0])
    expect(onHover).toHaveBeenCalledWith(0)
    fireEvent.click(options[0])
    expect(command).toHaveBeenCalledWith(items[0])
  })

  it('says when nothing matches', () => {
    const props = { active: 0, onHover: vi.fn(), command: vi.fn() }
    const { rerender } = render(<NoteLinkList items={[]} query="zz" {...props} />)
    expect(screen.getByText('No note called “zz”')).toBeInTheDocument()
    rerender(<NoteLinkList items={[]} query="" {...props} />)
    expect(screen.getByText('No other notes yet')).toBeInTheDocument()
  })
})
