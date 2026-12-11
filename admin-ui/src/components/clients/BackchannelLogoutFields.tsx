import type { Control } from "react-hook-form";
import { Input, Stack, Switch } from "@yarcl/react";
import { FormField } from "../FormField";
import { logoutTip } from "./clientTips";
import type { ClientFormValues } from "./clientForm";

export function validateBackchannelUri(value: string | undefined, clientType: string | undefined) {
  if (!value) return true;
  if (/[ \t\r\n]/.test(value)) return "Must not contain spaces";
  if (value.includes("#")) return "Must not include a fragment";
  let u: URL;
  try {
    u = new URL(value);
  } catch {
    return "Must be an absolute URL";
  }
  if (u.username || u.password) return "Must not include credentials";
  if (u.protocol === "https:") return true;
  if (u.protocol === "http:") return clientType === "confidential" ? true : "Public clients must use https";
  return "Must use https or http";
}

interface BackchannelLogoutFieldsProps {
  control: Control<ClientFormValues>;
  clientType: string | undefined;
}

export default function BackchannelLogoutFields({ control, clientType }: BackchannelLogoutFieldsProps) {
  return (
    <Stack gap="md">
      <FormField
        control={control}
        name="backchannel_logout_uri"
        label="Back-Channel Logout URI"
        tooltip={logoutTip("backchannel_logout_uri")}
        rules={{ validate: (value) => validateBackchannelUri(value as string | undefined, clientType) }}
      >
        {(field) => <Input {...field} value={field.value ?? ""} placeholder="https://app.example.com/backchannel-logout" />}
      </FormField>

      <FormField
        control={control}
        name="backchannel_logout_session_required"
        label="Require Session ID (sid)"
        tooltip={logoutTip("backchannel_logout_session_required")}
      >
        {(field) => (
          <Switch
            name={field.name}
            ref={field.ref}
            checked={!!field.value}
            onChange={(e) => field.onChange(e.target.checked)}
            onBlur={field.onBlur}
          />
        )}
      </FormField>
    </Stack>
  );
}
