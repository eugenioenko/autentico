import Spinner from './Spinner';

// Keep startup, authentication and callback loading on the same surface.
export default function LoadingState({ fullScreen = false }: { fullScreen?: boolean }) {
  return (
    <div
      role="status"
      className={fullScreen
        ? 'min-h-dvh flex items-center justify-center bg-theme-body'
        : 'min-h-40 flex items-center justify-center'}
    >
      <span className="sr-only">Loading…</span>
      <div className="loading-indicator" aria-hidden="true">
        <Spinner />
      </div>
    </div>
  );
}
