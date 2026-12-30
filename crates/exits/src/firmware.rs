//! The first guest's progress out of firmware, and what the host owes it at
//! each step.
//!
//! The boot manager is started through the portal, the loader is handled on the
//! first `ExitBootServices` hook, EBS eventually succeeds, and the guest leaves
//! the portal for good. Each transition arrives here as a notification, and
//! each is the moment something the host was waiting to do becomes possible.

use inject::Pending;
use log::{error, info, warn};
use partition::Partition;
use portal::{Notification, Portal};
use vcpu::{Flow, Vcpu};
use x86_64::PhysAddr;

use crate::{instruction::Completion, tpm, usb, variable::Variable};

/// What the host does once firmware's services are gone.
///
/// The other processors are started here rather than during bring-up because
/// starting one uses the temporary low page only after firmware has returned
/// successfully from `ExitBootServices`.
#[derive(Clone, Copy, Debug)]
pub struct Boot {
    /// Where the trampoline the other processors start on has been placed.
    pub trampoline: PhysAddr,
    /// What each of them runs once it is up. It never returns: a processor that
    /// finished this would have nowhere to go back to.
    pub attach: fn() -> !,
}

/// A `VMMCALL` that is not one of the portal's notifications at this point of
/// the guest's way out of firmware.
///
/// Nothing in the guest but the portal sends one, so the caller decides what
/// such a call means: on a guest that may use the instruction for itself it is
/// the guest's own, and elsewhere it is a guest doing something no guest of
/// this hypervisor has any business doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stray {
    /// The call was made on a processor that has no portal, which is every one
    /// but the one the guest was entered on.
    NoPortal,
    /// The call carried a marker the portal never writes.
    Unknown {
        /// What it carried.
        marker: u64,
    },
    /// The call carried a marker the portal writes, at a point it could not
    /// have — this names which.
    OutOfOrder(&'static str),
}

impl core::fmt::Display for Stray {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoPortal => f.write_str("a processor with no portal issued VMMCALL"),
            Self::Unknown { marker } => {
                write!(
                    f,
                    "the guest issued VMMCALL with unknown marker {marker:#x}"
                )
            }
            Self::OutOfOrder(what) => write!(f, "the guest sent {what}"),
        }
    }
}

/// How far the guest has got out of firmware.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Inside the portal, with firmware's boot services live and the
    /// `ExitBootServices` wrapper installed in them.
    Portal,
    /// The first EBS hook has handled the loader, either by wiping it after a
    /// successful unload or by recording that firmware rejected the unload.
    LoaderHandled,
    /// The wrapper reported success, so firmware's services are gone and the
    /// other processors have been started — but the guest is still returning
    /// through the portal, which therefore has to stay where it is.
    Handed,
    /// The guest has left the portal and the portal has been taken back. No
    /// hypervisor memory is visible to the guest any more.
    Gone,
}

/// The guest's way out of firmware: the pages it goes through, and how far
/// along them it is.
///
/// One of these exists on one processor: the one the guest is entered on, which
/// is the only one that ever sees the portal. Every other processor joins a
/// guest that is already past firmware — it exists *because* `ExitBootServices`
/// succeeded — and has nothing here to keep track of.
///
/// That is why this is not shared state despite describing the guest rather
/// than a processor. Both things a stage decides are questions only the boot
/// processor can be asked: whether the instruction pointer *it* stopped at is
/// still inside the portal, and whether *it* has run the wrapper yet.
#[derive(Debug)]
pub(crate) struct Firmware {
    portal: Portal,
    boot: Boot,
    stage: Stage,
    /// The `SecureBoot` read, shadowed to answer `1` (enabled).
    variable: Variable,
    /// The `SetupMode` read, shadowed to answer `0` (not in setup) so it stays
    /// consistent with the spoofed `SecureBoot`.
    setupmode: Variable,
}

impl Firmware {
    /// A guest that has not been entered yet.
    pub(crate) const fn new(portal: Portal, boot: Boot) -> Self {
        Self {
            portal,
            boot,
            stage: Stage::Portal,
            variable: Variable::new(1),
            setupmode: Variable::new(0),
        }
    }

    /// Whether firmware has handed the machine over: `ExitBootServices`
    /// succeeded, whether or not the guest has left the portal yet.
    pub(crate) const fn past_handover(&self) -> bool {
        matches!(self.stage, Stage::Handed | Stage::Gone)
    }

    /// Acts on one of the portal's notifications.
    ///
    /// # Errors
    ///
    /// [`Stray`] for a call the portal could not have made at this point of
    /// the guest's way out of firmware, which the caller answers.
    pub(crate) fn notified(
        &mut self,
        vcpu: &mut Vcpu,
        partition: &'static Partition,
        interrupts: &mut Pending,
        completed: Completion,
    ) -> Result<Flow, Stray> {
        let marker = vcpu.registers().rdx;
        match Notification::from_bits(marker) {
            Some(
                notification @ (Notification::VariableArm
                | Notification::VariableComplete
                | Notification::SetupModeArm
                | Notification::SetupModeComplete),
            ) => self.variable_notification(vcpu, partition, interrupts, completed, notification),
            Some(Notification::LoaderUnloaded) => self.loader(vcpu, true, interrupts, completed),
            Some(Notification::LoaderSkipped) => self.loader(vcpu, false, interrupts, completed),
            Some(Notification::ExitSucceeded) => {
                self.handed(vcpu, partition, interrupts, completed)
            }
            // Only firmware's own services can return from starting the boot
            // application, and they are gone once `ExitBootServices` has
            // succeeded.
            Some(Notification::StartReturned)
                if matches!(self.stage, Stage::Portal | Stage::LoaderHandled) =>
            {
                leaving!(
                    "exits: firmware StartImage returned status {:#x}",
                    vcpu.primary_save().rax
                );
                Ok(Flow::Leave)
            }
            Some(Notification::StartReturned) => Err(Stray::OutOfOrder(
                "a StartImage return after ExitBootServices succeeded",
            )),
            // A marker the portal never writes means something other than the
            // portal made the call.
            None => Err(Stray::Unknown { marker }),
        }
    }

    /// Answers the portal's two variable-copy notifications.
    ///
    /// Both are recognized by their exact relocated call sites rather than
    /// by marker alone, and both run the one attempt this guest is allowed.
    /// The reply is a single bit: zero in `RAX` sends the portal on, and one
    /// sends it down the failure path with its console message and stall. A
    /// restoration that failed is answered by stopping the guest rather than
    /// by a reply, because the operation the portal does next — freeing its
    /// page — must not run against a page the tables still hold.
    fn variable_notification(
        &mut self,
        vcpu: &mut Vcpu,
        partition: &Partition,
        interrupts: &mut Pending,
        completed: Completion,
        notification: Notification,
    ) -> Result<Flow, Stray> {
        if self.stage != Stage::Portal
            || !self
                .portal
                .notification_at(notification, vcpu.primary_save().rip)
        {
            return Err(Stray::OutOfOrder(
                "an EFI variable notification outside its bootstrap portal call site",
            ));
        }
        // Each variable has its own relocated call sites and its own attempt,
        // so the notification selects which one it belongs to.
        let variable = match notification {
            Notification::VariableArm | Notification::VariableComplete => &mut self.variable,
            Notification::SetupModeArm | Notification::SetupModeComplete => &mut self.setupmode,
            _ => {
                return Err(Stray::OutOfOrder(
                    "a notification that is not an EFI variable transaction",
                ));
            }
        };
        let result = match notification {
            Notification::VariableArm | Notification::SetupModeArm if variable.ready() => {
                variable.arm(vcpu, partition)
            }
            Notification::VariableComplete | Notification::SetupModeComplete
                if variable.running() =>
            {
                variable.complete(partition, vcpu.registers().rcx, vcpu.registers().r8)
            }
            _ => {
                return Err(Stray::OutOfOrder(
                    "a duplicate or out-of-order EFI variable notification",
                ));
            }
        };
        let succeeded = match result {
            Ok(succeeded) => succeeded,
            Err(error) => {
                leaving!("exits: EFI variable output page restoration failed: {error}");
                return Ok(Flow::Leave);
            }
        };
        vcpu.primary_save_mut().rax = u64::from(!succeeded);
        completed.apply(vcpu, interrupts);
        Ok(Flow::Resume)
    }

    /// Recognizes the bootstrap variable's trapped page before ordinary MMIO
    /// dispatch.
    ///
    /// This runs ahead of [`crate::npf`], because a page held out of the
    /// guest's memory is nothing a device description can be found for — the
    /// answer has to come from what armed the trap.
    pub(crate) fn variable_fault(&mut self, vcpu: &Vcpu, partition: &Partition) -> Option<Flow> {
        // The fault lands on at most one of the two output pages; whichever is
        // not armed answers `None` and the other is tried.
        self.variable
            .fault(vcpu, partition)
            .or_else(|| self.setupmode.fault(vcpu, partition))
    }

    /// Gives back a temporary output page before stopping or resetting a
    /// guest.
    ///
    /// A trap that cannot be given back is not a state the guest can be
    /// entered again for, so `false` here ends the guest.
    pub(crate) fn cancel_variable(&mut self, partition: &Partition) -> bool {
        // Both temporary output pages are given back; either failing ends the
        // guest, and both are attempted before reporting.
        let secureboot = self.variable.cancel(partition);
        let setupmode = self.setupmode.cancel(partition);
        match secureboot.and(setupmode) {
            Ok(()) => true,
            Err(error) => {
                leaving!("exits: EFI variable output page cleanup failed: {error}");
                false
            }
        }
    }

    /// Records the first EBS hook and removes the loader's contents after
    /// firmware has released its image pages.
    fn loader(
        &mut self,
        vcpu: &mut Vcpu,
        unloaded: bool,
        interrupts: &mut Pending,
        completed: Completion,
    ) -> Result<Flow, Stray> {
        // The copy protocol lives entirely inside StartImage, which no EBS
        // hook can be called through, so a loader notification while it runs
        // is not the portal talking.
        if self.stage != Stage::Portal || self.variable.running() || self.setupmode.running() {
            return Err(Stray::OutOfOrder(
                "a duplicate or out-of-order loader notification",
            ));
        }
        let status = vcpu.primary_save().rax;
        let wiped = if unloaded {
            match self.portal.wipe_loader() {
                Ok(()) => {
                    info!("exits: hv-loader image unloaded and wiped");
                    true
                }
                Err(error) => {
                    warn!("exits: hv-loader was unloaded but could not be wiped: {error}");
                    false
                }
            }
        } else {
            warn!("exits: firmware rejected hv-loader UnloadImage with status {status:#x}");
            false
        };
        let transition = if wiped {
            self.portal.mark_loader_handled()
        } else {
            self.portal.mark_loader_skipped()
        };
        if let Err(error) = transition {
            leaving!("exits: could not publish the loader state: {error}");
            return Ok(Flow::Leave);
        }
        self.stage = Stage::LoaderHandled;
        completed.apply(vcpu, interrupts);
        Ok(Flow::Resume)
    }

    /// Takes the portal back, once the guest has finished with it.
    ///
    /// Two conditions, and both are needed. `ExitBootServices` must have
    /// returned, because until it has, the wrapper can still be called and the
    /// pages have to be callable. And the guest must be executing somewhere
    /// other than the portal, because the wrapper returns through the portal
    /// after it notifies the host — concealing the pages at the notification
    /// itself would take the ground out from under the instruction after it.
    ///
    /// After both hold, nothing can reach the portal again: firmware's
    /// boot-services table is gone along with the pointer the wrapper was
    /// installed in, and nothing else in the guest knows the address.
    pub(crate) fn retire(&mut self, vcpu: &mut Vcpu, partition: &Partition) {
        if self.stage != Stage::Handed || self.portal.holds(vcpu.primary_save().rip) {
            return;
        }
        // Moved whatever comes of the attempt. A portal that could not be taken
        // back now cannot be taken back at the next exit either, and retrying
        // would report the same failure for the rest of the guest's life.
        self.stage = Stage::Gone;
        match partition
            .conceal(self.portal.entry(), self.portal.bytes())
            .and_then(|change| partition.barrier(change))
        {
            Ok(()) => {
                // The tables now permit less than they did, and every processor
                // that has run this guest may have cached what they used to say
                // — so the barrier above is what makes each of them discard it,
                // this one at its own next entry.
                info!("exits: the portal is behind the guest and reads as zeroes again");
            }
            // Not fatal to the guest: the pages stay visible and read-only, so
            // the guest carries on correctly and the hypervisor keeps one page
            // of its own on show. Worth saying so loudly rather than stopping a
            // boot that would otherwise finish.
            Err(error) => error!("exits: the portal could not be taken back: {error}"),
        }
    }

    /// Restores firmware's table, takes the legacy interrupt controllers and
    /// the storage controllers back, and starts the other processors now
    /// that firmware no longer owns the machine.
    ///
    /// The controllers go first, and before anything else here, because they
    /// are the one piece of the machine that was handed *to* the guest
    /// rather than kept from it. Firmware needed them: its own periodic
    /// timer arrives through them, on vectors it chose and only it had
    /// handlers for, and it programmed them long before this hypervisor
    /// existed. Past this point nothing is coming back for that
    /// configuration — every operating system reinitializes
    /// both controllers from scratch before it uses either — while an input
    /// left open is an interrupt arriving on a number no guest has claimed
    /// and nothing here can name, because the vector base is write-only and
    /// cannot be read back.
    ///
    /// The storage controllers go next, and still before the others are
    /// started, for two reasons. Taking one over means writing to its
    /// configuration space — asking a base address register how far it
    /// decodes — which is this hypervisor's to do from exactly this moment:
    /// the guest's `ExitBootServices` has returned and nothing of the
    /// guest's owns a device yet. And the takeover registers regions of the
    /// guest's memory and maps the doorbells behind them, whose barriers
    /// cost one interprocessor interrupt per processor once they are running
    /// and nothing at all while this is the only one.
    fn handed(
        &mut self,
        vcpu: &mut Vcpu,
        partition: &'static Partition,
        interrupts: &mut Pending,
        completed: Completion,
    ) -> Result<Flow, Stray> {
        // The copy lives and dies inside StartImage, before any attempt to
        // leave the boot services reaches the wrapper at all; `Running` here
        // can therefore only describe a call that was not the portal's.
        if self.variable.running() || self.setupmode.running() {
            return Err(Stray::OutOfOrder(
                "ExitBootServices succeeding during an EFI variable transaction",
            ));
        }
        if self.stage == Stage::Portal {
            return Err(Stray::OutOfOrder(
                "ExitBootServices succeeding before the loader transition",
            ));
        }
        if self.stage == Stage::LoaderHandled {
            if let Err(error) = self.portal.restore_boot_services() {
                leaving!("exits: the original BootServices table could not be restored: {error}");
                return Ok(Flow::Leave);
            }
            info!("exits: restored the original BootServices table");
            match apic::mask_legacy() {
                Ok(true) => {
                    info!("exits: legacy controllers masked again, firmware is done with them");
                }
                Ok(false) => {}
                // Not fatal to the guest, and not a reason to stop a boot that
                // will otherwise finish: what is left is firmware's own masks,
                // which is the state the machine was in a moment ago.
                Err(error) => warn!("exits: the legacy controllers could not be masked: {error}"),
            }
            // Not fatal to the guest, for the same reason the masked
            // controllers were not: a guest whose drives answer with their
            // real serial numbers still boots, and a guest that does not
            // boot is the worse failure.
            if let Err(error) = nvme::adopt(partition) {
                warn!("exits: the nvme controllers could not be taken over: {error}");
            }
            // The network controllers are taken over in the same moment and
            // for the same reasons: this is the one window in which their
            // registers are this hypervisor's to read and their serial
            // EEPROMs to drive, and the same fail-open rule holds — a guest
            // that boots reading one real address beats one that does not
            // boot.
            if let Err(error) = ethernet::adopt(partition) {
                warn!("exits: the ethernet controllers could not be taken over: {error}");
            }
            if let Err(error) = nvidia::adopt(partition) {
                warn!("exits: the nvidia gpus could not be taken over: {error}");
            }
            // The machine's TPM is taken over in the same moment: firmware has
            // measured everything it will into it and nothing of the guest's
            // has driven it yet, and its pages are backed while barriers cost
            // nothing and before any other processor could be driving it.
            tpm::take_over(vcpu, partition);
            // The USB host controllers are taken over in the same moment and
            // for the same reasons: firmware's driver has left them, nothing of
            // the guest's drives them yet, and their pages are intercepted
            // while barriers cost nothing.
            usb::take_over(partition);
            info!("exits: About to boot APICs");
            let started = apic::start(self.boot.trampoline, self.boot.attach);
            // Whatever came of it, and before the guest is let go: every
            // processor that was going to become this hypervisor's has done so,
            // so from here on a startup message the guest sends can only be one
            // aimed at a processor the guest itself owns. One that failed to
            // start is the sharpest case — it sits in firmware's wait-for-startup
            // state, where a forwarded message would give the guest a processor
            // with no nested tables at all.
            vlapic::bring_up_finished();
            match started {
                Ok(started) => {
                    self.stage = Stage::Handed;
                    info!(
                        "exits: ExitBootServices succeeded; {} of {} processors online",
                        started.online, started.startable
                    );
                }
                Err(error) => {
                    leaving!("exits: application processors could not start: {error}");
                    return Ok(Flow::Leave);
                }
            }
        } else {
            return Err(Stray::OutOfOrder(
                "a duplicate or out-of-order successful ExitBootServices notification",
            ));
        }
        completed.apply(vcpu, interrupts);
        Ok(Flow::Resume)
    }
}
