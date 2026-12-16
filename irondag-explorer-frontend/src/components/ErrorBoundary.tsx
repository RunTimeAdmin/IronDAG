import { Component, type ReactNode } from 'react'
import { EmptyState } from './ui/EmptyState'
import { Button } from './ui/Button'

/** Shows a message instead of a blank page when a page fails to render, for example
 *  on a malformed value from the node. Give it a key that changes with the page. */
export class ErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false }

  static getDerivedStateFromError() {
    return { failed: true }
  }

  render() {
    if (!this.state.failed) return this.props.children
    return (
      <div className="card">
        <EmptyState
          tone="error"
          title="This page could not be shown"
          body="The data it received could not be read, or part of the page did not load."
          action={<Button size="sm" onClick={() => window.location.reload()}>Reload</Button>}
        />
      </div>
    )
  }
}
