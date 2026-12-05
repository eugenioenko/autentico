import React, { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { IconKey } from '@tabler/icons-react';
import api from '../api';
import { performPasskeyRegistration } from '../lib/passkey';
import { extractError } from '../lib/utils';
import Card from './Card';
import Button from './Button';
import Alert from './Alert';
import StatusDot from './StatusDot';
import PasswordPrompt from './PasswordPrompt';
import Modal from './Modal';

const PasskeyCard: React.FC = () => {
  const { data: passkeys, refetch } = useQuery({
    queryKey: ['passkeys'],
    queryFn: () => api.get('/passkeys').then((res) => res.data.data),
  });

  const [addError, setAddError] = useState('');
  const [deleteError, setDeleteError] = useState('');
  const [isAdding, setIsAdding] = useState(false);
  const [showAddPrompt, setShowAddPrompt] = useState(false);
  const [showDeletePrompt, setShowDeletePrompt] = useState<string | null>(null);
  const [renameID, setRenameID] = useState<string | null>(null);
  const [renameName, setRenameName] = useState('');
  const [renameError, setRenameError] = useState('');
  const [isRenaming, setIsRenaming] = useState(false);

  const handleRename = async (e: React.FormEvent) => {
    e.preventDefault();
    // Issue #631: display labels must contain a name after trimming whitespace.
    if (!renameID || !renameName.trim() || isRenaming) return;
    setRenameError('');
    setIsRenaming(true);
    try {
      await api.patch(`/passkeys/${encodeURIComponent(renameID)}`, { name: renameName.trim() });
      setRenameID(null);
      refetch();
    } catch (err: unknown) {
      setRenameError(extractError(err, 'Failed to rename passkey.'));
    } finally {
      setIsRenaming(false);
    }
  };

  const handleAdd = async (password: string) => {
    setAddError('');
    setIsAdding(true);
    setShowAddPrompt(false);
    try {
      const beginRes = await api.post('/passkeys/register/begin', { current_password: password });
      const data = beginRes.data.data;
      const credential = await performPasskeyRegistration(data);
      await api.post(`/passkeys/register/finish?challenge_id=${data.challenge_id}`, credential);
      refetch();
    } catch (err: unknown) {
      if (err instanceof Error && err.message.includes('cancel')) {
        setAddError('Passkey registration was cancelled.');
      } else {
        setAddError(extractError(err, 'Failed to add passkey.'));
      }
    } finally {
      setIsAdding(false);
    }
  };

  const handleDelete = async (password: string) => {
    if (!showDeletePrompt) return;
    setDeleteError('');
    const id = showDeletePrompt;
    setShowDeletePrompt(null);
    try {
      await api.delete(`/passkeys/${id}`, { data: { current_password: password } });
      refetch();
    } catch (err: unknown) {
      setDeleteError(extractError(err, 'Failed to delete passkey.'));
    }
  };

  return (
    <>
      {renameID && (
        <Modal title="Rename Passkey" onClose={() => { if (!isRenaming) setRenameID(null); }}>
          <form onSubmit={handleRename} className="space-y-4">
            <div>
              <label htmlFor="passkey-name">Passkey name</label>
              <input
                id="passkey-name"
                type="text"
                value={renameName}
                onChange={(e) => setRenameName(e.target.value)}
                maxLength={100}
                required
                autoFocus
                disabled={isRenaming}
              />
            </div>
            {renameError && <Alert type="danger" message={renameError} />}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="ghost" disabled={isRenaming} onClick={() => setRenameID(null)}>
                Cancel
              </Button>
              <Button type="submit" disabled={isRenaming || !renameName.trim()}>
                {isRenaming ? 'Saving…' : 'Save'}
              </Button>
            </div>
          </form>
        </Modal>
      )}
      {showAddPrompt && (
        <PasswordPrompt
          title="Add Passkey"
          message="Enter your password to register a new passkey."
          confirmLabel="Continue"
          onConfirm={handleAdd}
          onCancel={() => setShowAddPrompt(false)}
        />
      )}
      {showDeletePrompt && (
        <PasswordPrompt
          title="Remove Passkey"
          message="Enter your password to remove this passkey."
          confirmLabel="Remove"
          onConfirm={handleDelete}
          onCancel={() => setShowDeletePrompt(null)}
        />
      )}
      <Card
        title="Passkeys"
        description="Biometrics or security keys for passwordless login."
        action={
          <Button onClick={() => setShowAddPrompt(true)} disabled={isAdding} data-testid="add-passkey-btn">
            {isAdding ? 'Registering…' : 'Add Passkey'}
          </Button>
        }
      >
        {addError && <Alert type="danger" message={addError} className="mb-2" />}
        {deleteError && <Alert type="danger" message={deleteError} className="mb-2" />}
        {passkeys && passkeys.length > 0 ? (
          <div className="divide-y divide-theme-fg/10 mt-1">
            {passkeys.map((pk: { id: string; name: string; created_at: string }) => (
              <div key={pk.id} className="py-3.5 flex flex-wrap items-center justify-between gap-4">
                <div className="flex items-center gap-3 min-w-0">
                  <div className="w-8 h-8 rounded-full bg-theme-body flex items-center justify-center flex-shrink-0">
                    <IconKey size={14} className="text-theme-fg" />
                  </div>
                  <div className="min-w-0">
                    <p className="text-sm font-semibold break-words">{pk.name || 'Unnamed Passkey'}</p>
                    <p className="text-xs text-theme-muted">
                      Added {new Date(pk.created_at).toLocaleDateString()}
                    </p>
                  </div>
                </div>
                <div className="flex flex-shrink-0 gap-2">
                  <Button
                    variant="ghost"
                    onClick={() => {
                      setRenameID(pk.id);
                      setRenameName(pk.name);
                      setRenameError('');
                    }}
                  >
                    Rename
                  </Button>
                  <Button variant="danger" onClick={() => setShowDeletePrompt(pk.id)}>
                    Remove
                  </Button>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="flex items-center gap-2 mt-1">
            <StatusDot active={false} />
            <span className="text-sm text-theme-fg">No passkeys registered</span>
          </div>
        )}
      </Card>
    </>
  );
};

export default PasskeyCard;
