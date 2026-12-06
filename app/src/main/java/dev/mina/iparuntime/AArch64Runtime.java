package dev.mina.iparuntime;

/**
 * Coordinates the dyld image graph, one shared AArch64 address space and the
 * Objective-C metadata/IMP bridge for a single emulated process.
 */
final class AArch64Runtime {
    private final DyldLinker linker;
    private final AArch64Cpu.HostCalls hostCalls;
    private DyldRuntime.LoadedImage mainImage;
    private AArch64Cpu cpu;
    private ObjCRuntime objc;

    AArch64Runtime(DyldLinker linker, AArch64Cpu.HostCalls hostCalls) {
        if (linker == null) throw new IllegalArgumentException("dyld linker is required");
        this.linker = linker;
        this.hostCalls = hostCalls;
    }

    DyldRuntime.LoadedImage loadMain(String installName, byte[] macho) {
        if (mainImage != null) throw new IllegalStateException("runtime session already has a main image");
        mainImage = linker.loadMain(installName, macho);
        cpu = AArch64Cpu.forImages(linker.loadedImages(), hostCalls);
        objc = ObjCRuntime.load(mainImage);
        return mainImage;
    }

    DyldRuntime.LoadedImage mainImage() {
        ensureLoaded();
        return mainImage;
    }

    AArch64Cpu cpu() {
        ensureLoaded();
        return cpu;
    }

    ObjCRuntime objectiveCRuntime() {
        ensureLoaded();
        return objc;
    }

    long invokeExport(String symbol, long[] arguments, long instructionBudget) {
        ensureLoaded();
        long address = mainImage.lookupExport(symbol);
        if (address == 0) throw new IllegalArgumentException("main image does not export " + symbol);
        return invokeAddress(address, arguments, instructionBudget);
    }

    long invokeEntryPoint(long[] arguments, long instructionBudget) {
        ensureLoaded();
        long address = mainImage.entryPoint();
        if (address == 0) throw new IllegalStateException("Mach-O has no supported LC_MAIN entry point");
        return invokeAddress(address, arguments, instructionBudget);
    }

    long invokeAddress(long address, long[] arguments, long instructionBudget) {
        ensureLoaded();
        long[] args = arguments == null ? new long[0] : arguments;
        if (args.length > 8) throw new IllegalArgumentException("AArch64 integer ABI supports at most x0-x7 here");
        // Prepare a top-level AAPCS64 call. The interpreter retains its mapped stack.
        for (int i = 0; i <= 17; i++) cpu.setRegister(i, 0);
        for (int i = 0; i < args.length; i++) cpu.setRegister(i, args[i]);
        cpu.setRegister(30, 0);
        return cpu.run(address, instructionBudget).x0;
    }

    long allocObjectiveCObject(String className) {
        ensureLoaded();
        if (!(hostCalls instanceof DarwinRuntimeEnvironment))
            throw new IllegalStateException("native Objective-C allocation requires Darwin heap support");
        return objc.allocNative(cpu,(DarwinRuntimeEnvironment)hostCalls,className);
    }

    void deallocObjectiveCObject(long objectAddress) {
        ensureLoaded();
        if (!(hostCalls instanceof DarwinRuntimeEnvironment))
            throw new IllegalStateException("native Objective-C deallocation requires Darwin heap support");
        objc.deallocNative((DarwinRuntimeEnvironment)hostCalls,objectAddress);
    }

    long sendNativeObjectiveCMessage(long receiverAddress,long selectorAddress,String selector,
                                     long[] arguments,long instructionBudget) {
        ensureLoaded();
        return objc.sendNativeObjectMessage(cpu,receiverAddress,selectorAddress,selector,
                arguments,instructionBudget);
    }

    long sendObjectiveCMessage(String className, boolean classMethod,
                               long receiverAddress, long selectorAddress, String selector,
                               long[] arguments, long instructionBudget) {
        ensureLoaded();
        return objc.sendNativeMessage(cpu, className, classMethod, receiverAddress,
                selectorAddress, selector, arguments, instructionBudget);
    }

    static AArch64Runtime withDarwin(DyldLinker.LibraryProvider fallbackLibraries,
                                        DyldLinker.SlideProvider slideProvider,
                                        DarwinSyscallBridge.OutputSink output,
                                        long processId) {
        DarwinRuntimeEnvironment environment =
                new DarwinRuntimeEnvironment(fallbackLibraries,output,processId);
        DyldLinker linker = new DyldLinker(environment,slideProvider);
        return new AArch64Runtime(linker,environment);
    }

    DyldRuntime.LoadedImage linkedImage(String installName) {
        return linker.image(installName);
    }

    private void ensureLoaded() {
        if (mainImage == null || cpu == null || objc == null)
            throw new IllegalStateException("runtime session has not loaded a main image");
    }
}
