"use client";

import { useState } from "react";
import { PasskeyEnrollment } from "@/components/identkit/passkey-enrollment";
import { StepUpDialog } from "@/components/identkit/step-up-dialog";
import { useRouter } from "@/i18n/navigation";
import { useIdentkitMessages } from "@/lib/identkit-messages";

export function PasskeysDemo() {
  const messages = useIdentkitMessages();
  const router = useRouter();
  const [stepUp, setStepUp] = useState(false);
  // A new key remounts the enrollment after a step-up, so the person can try again.
  const [round, setRound] = useState(0);
  return (
    <>
      <PasskeyEnrollment
        key={round}
        messages={messages}
        onSkip={() => router.push("/")}
        onStepUpRequired={() => setStepUp(true)}
      />
      <StepUpDialog
        open={stepUp}
        onOpenChange={setStepUp}
        methods={["passkey", "totp", "email_otp"]}
        messages={messages}
        onGranted={() => setRound((n) => n + 1)}
      />
    </>
  );
}
