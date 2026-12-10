import { useEffect, useRef } from 'react'

// Only the topmost stacked dialog owns keyboard focus and Escape.
export function useModalDialog<T extends HTMLElement = HTMLElement>(onClose: () => void, open = true) {
  const ref = useRef<T>(null)
  const close = useRef(onClose)
  close.current = onClose
  useEffect(() => {
    const dialog = ref.current
    if (!open || !dialog) return
    const previous = document.activeElement
    const controls = () => Array.from(dialog.querySelectorAll<HTMLElement>('button:not([disabled]), input:not([disabled]), textarea:not([disabled]), select:not([disabled]), a[href], summary, [tabindex="0"]'))
      .filter(el => !el.closest('[hidden]') && !Array.from(dialog.querySelectorAll('details:not([open])')).some(d => d.contains(el) && !(el.tagName === 'SUMMARY' && el.parentElement === d)))
    ;(controls()[0] || dialog).focus()
    const keydown = (event: KeyboardEvent) => {
      const dialogs = document.querySelectorAll('[aria-modal="true"]')
      if (dialogs[dialogs.length - 1] !== dialog) return
      if (event.key === 'Escape') {
        event.preventDefault(); event.stopImmediatePropagation(); close.current()
      } else if (event.key === 'Tab') {
        const nodes = controls(), first = nodes[0] || dialog, last = nodes[nodes.length - 1] || dialog
        if (!dialog.contains(document.activeElement) || (event.shiftKey ? document.activeElement === first : document.activeElement === last) || !nodes.length) {
          event.preventDefault(); (event.shiftKey ? last : first).focus()
        }
      }
    }
    window.addEventListener('keydown', keydown, true)
    return () => {
      window.removeEventListener('keydown', keydown, true)
      if (previous instanceof HTMLElement && previous.isConnected) previous.focus()
    }
  }, [open])
  return ref
}
