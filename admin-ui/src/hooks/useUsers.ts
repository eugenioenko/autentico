import {
  keepPreviousData,
  useQuery,
  useMutation,
  useQueryClient,
} from "@tanstack/react-query";
import {
  listUsers,
  getUser,
  createUser,
  updateUser,
  deleteUser,
  unlockUser,
  lookupUsersByIds,
} from "../api/users";
import type { ListParams } from "../api/users";
import type { UserCreateRequest, UserUpdateRequest } from "../types/user";

const USERS_KEY = ["users"] as const;

export function useUsers(params?: ListParams) {
  return useQuery({
    queryKey: [...USERS_KEY, params],
    queryFn: () => listUsers(params),
  });
}

export function useUser(id: string) {
  return useQuery({
    queryKey: [...USERS_KEY, id],
    queryFn: () => getUser(id),
    enabled: !!id,
  });
}

export function useUsersByIds(ids: string[]) {
  const sorted = [...ids].sort();
  return useQuery({
    queryKey: [...USERS_KEY, "lookup", sorted],
    queryFn: () => lookupUsersByIds(sorted),
    enabled: sorted.length > 0,
    placeholderData: keepPreviousData,
  });
}

export function useCreateUser() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (data: UserCreateRequest) => createUser(data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: USERS_KEY });
    },
  });
}

export function useUpdateUser() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ id, data }: { id: string; data: UserUpdateRequest }) =>
      updateUser(id, data),
    onSuccess: (_, { data }) => {
      // A role edit can demote the signed-in administrator.
      if (data.role) queryClient.invalidateQueries({ queryKey: ["admin-access"] });
      queryClient.invalidateQueries({ queryKey: USERS_KEY });
    },
  });
}

export function useDeleteUser() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => deleteUser(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: USERS_KEY });
    },
  });
}

export function useUnlockUser() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => unlockUser(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: USERS_KEY });
    },
  });
}
