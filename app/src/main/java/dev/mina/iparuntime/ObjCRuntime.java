package dev.mina.iparuntime;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Bounded Objective-C metadata reader and bridge dispatcher.
 *
 * It registers class records and method metadata from a loaded ARM64 image.
 * Native IMP addresses are metadata only: a native ARM64 CPU/JIT backend is
 * required before those machine-code implementations can be invoked.
 */
final class ObjCRuntime {
    private static final int MAX_CLASSES = 100000;
    private static final int MAX_METHODS_PER_LIST = 100000;
    private static final long MAX_METHOD_LIST_BYTES = 16L * 1024L * 1024L;

    interface BridgeMethod {
        Object invoke(RuntimeObject receiver, Object... arguments);
    }

    private final DyldRuntime.LoadedImage image;
    private final Map<Long, ObjCClass> classesByAddress = new LinkedHashMap<>();
    private final Map<String, ObjCClass> classesByName = new LinkedHashMap<>();
    private final Map<String, BridgeMethod> bridgeMethods = new LinkedHashMap<>();
    private final List<String> warnings = new ArrayList<>();

    private ObjCRuntime(DyldRuntime.LoadedImage image) {
        if (image == null) throw new IllegalArgumentException("loaded image is required");
        this.image = image;
    }

    static ObjCRuntime load(DyldRuntime.LoadedImage image) {
        ObjCRuntime runtime = new ObjCRuntime(image);
        runtime.readClassList("__objc_classlist");
        runtime.readClassList("__objc_nlclslist");
        return runtime;
    }

    private void readClassList(String sectionName) {
        DyldRuntime.Section section = image.findSection(sectionName);
        if (section == null || section.size == 0) return;
        if ((section.size & 7L) != 0) {
            warnings.add(sectionName + " size is not pointer aligned");
        }
        long count = section.size / 8L;
        if (count > MAX_CLASSES) {
            warnings.add(sectionName + " exceeds class-count limit");
            return;
        }
        for (long i = 0; i < count; i++) {
            try {
                long address = image.readPointer(section.address + i * 8L);
                if (address == 0 || classesByAddress.containsKey(address)) continue;
                ObjCClass parsed = readClass(address);
                if (parsed == null) continue;
                classesByAddress.put(address, parsed);
                ObjCClass previous = classesByName.put(parsed.name, parsed);
                if (previous != null && previous.address != parsed.address) {
                    warnings.add("duplicate Objective-C class name: " + parsed.name);
                }
            } catch (RuntimeException ex) {
                warnings.add(sectionName + " entry " + i + " rejected: " + safeMessage(ex));
            }
        }
    }

    private ObjCClass readClass(long classAddress) {
        long superAddress = image.readPointer(classAddress + 8);
        long isaAddress = image.readPointer(classAddress);
        long dataBits = image.readPointer(classAddress + 32);
        long roAddress = dataBits & ~7L;
        if (roAddress == 0) return null;

        long nameAddress = image.readPointer(roAddress + 24);
        if (nameAddress == 0) return null;
        String name = image.readCString(nameAddress);
        if (name.isEmpty()) return null;

        int flags = image.readInt32(roAddress);
        int instanceStart = image.readInt32(roAddress + 4);
        int instanceSize = image.readInt32(roAddress + 8);
        long methodsAddress = image.readPointer(roAddress + 32);
        List<ObjCMethod> methods = methodsAddress == 0
                ? Collections.emptyList() : readMethodList(image, methodsAddress, name, false);

        List<ObjCMethod> classMethods = Collections.emptyList();
        if (isaAddress != 0) {
            try {
                long metaBits = image.readPointer(isaAddress + 32);
                long metaRo = metaBits & ~7L;
                if (metaRo != 0) {
                    long metaMethods = image.readPointer(metaRo + 32);
                    if (metaMethods != 0) classMethods = readMethodList(image, metaMethods, name, true);
                }
            } catch (RuntimeException ex) {
                warnings.add("metaclass methods unavailable for " + name + ": " + safeMessage(ex));
            }
        }

        return new ObjCClass(classAddress, isaAddress, superAddress, name, flags,
                instanceStart, instanceSize, methods, classMethods);
    }

    static List<ObjCMethod> readMethodList(DyldRuntime.LoadedImage image, long listAddress,
                                           String ownerClass, boolean classMethod) {
        if (listAddress == 0) return Collections.emptyList();
        int rawFlags = image.readInt32(listAddress);
        boolean relative = (rawFlags & 0x80000000) != 0;
        boolean directSelectors = (rawFlags & 0x40000000) != 0;
        int entrySize = rawFlags & 0xffff;
        int minimumEntrySize = relative ? 12 : 24;
        if (entrySize < minimumEntrySize || entrySize > 4096)
            throw new IllegalArgumentException("Objective-C method entry size is invalid");

        long count = image.readInt32(listAddress + 4) & 0xffffffffL;
        if (count > MAX_METHODS_PER_LIST || count * entrySize > MAX_METHOD_LIST_BYTES)
            throw new IllegalArgumentException("Objective-C method list exceeds safety limits");

        List<ObjCMethod> result = new ArrayList<>((int) count);
        long entries = listAddress + 8;
        for (int i = 0; i < (int) count; i++) {
            long entry = entries + (long) i * entrySize;
            long nameAddress;
            long typesAddress;
            long implementation;
            if (relative) {
                nameAddress = relativeAddress(entry, image.readInt32(entry));
                if (!directSelectors) nameAddress = image.readPointer(nameAddress);
                typesAddress = relativeAddress(entry + 4, image.readInt32(entry + 4));
                implementation = relativeAddress(entry + 8, image.readInt32(entry + 8));
            } else {
                nameAddress = image.readPointer(entry);
                typesAddress = image.readPointer(entry + 8);
                implementation = image.readPointer(entry + 16);
            }
            if (nameAddress == 0) continue;
            String selector = image.readCString(nameAddress);
            if (selector.isEmpty()) continue;
            String types = typesAddress == 0 ? "" : image.readCString(typesAddress);
            result.add(new ObjCMethod(ownerClass, selector, types, implementation, classMethod));
        }
        return result;
    }

    private static long relativeAddress(long fieldAddress, int delta) {
        try {
            return Math.addExact(fieldAddress, (long) delta);
        } catch (ArithmeticException ex) {
            throw new IllegalArgumentException("relative Objective-C method pointer overflow", ex);
        }
    }

    void registerBridgeMethod(String className, String selector, BridgeMethod implementation) {
        if (className == null || selector == null || implementation == null)
            throw new IllegalArgumentException("class, selector and bridge implementation are required");
        if (!classesByName.containsKey(className))
            throw new IllegalArgumentException("Objective-C class not found: " + className);
        bridgeMethods.put(methodKey(className, selector), implementation);
    }

    private long nextHostClassAddress = 0x00005f0000000000L;

    ObjCClass registerHostClass(String name,String superclassName,int instanceSize) {
        if (name == null || name.isEmpty() || instanceSize < 16 || instanceSize > 1024*1024)
            throw new IllegalArgumentException("invalid host Objective-C class definition");
        ObjCClass existing = classesByName.get(name);
        if (existing != null) return existing;
        ObjCClass parent = superclassName == null ? null : classesByName.get(superclassName);
        if (superclassName != null && parent == null)
            throw new IllegalArgumentException("host superclass is not registered: " + superclassName);
        long address = nextHostClassAddress;
        nextHostClassAddress += 0x1000;
        ObjCClass type = new ObjCClass(address,0,parent == null ? 0 : parent.address,name,
                0,0,instanceSize,Collections.<ObjCMethod>emptyList(),
                Collections.<ObjCMethod>emptyList());
        classesByAddress.put(address,type);
        classesByName.put(name,type);
        return type;
    }

    long allocNative(AArch64Cpu cpu,DarwinRuntimeEnvironment environment,String className) {
        if (cpu == null || environment == null) throw new IllegalArgumentException("CPU and Darwin heap are required");
        ObjCClass type = classesByName.get(className);
        if (type == null) throw new IllegalArgumentException("Objective-C class not found: " + className);
        int size = Math.max(16,type.instanceSize);
        if (size > 1024*1024) throw new IllegalArgumentException("Objective-C instance exceeds 1 MiB allocation limit");
        long address = environment.malloc(cpu,size);
        if (address == 0) throw new OutOfMemoryError("unable to allocate Objective-C instance of " + className);
        try {
            environment.zeroMemory(cpu,address,size);
            cpu.memory.write(address,8,type.address); // pointer-isa representation in this prototype ABI
            return address;
        } catch (RuntimeException ex) {
            environment.free(address);
            throw ex;
        }
    }

    void deallocNative(DarwinRuntimeEnvironment environment,long objectAddress) {
        if (environment == null) throw new IllegalArgumentException("Darwin heap is required");
        if (objectAddress == 0) return;
        environment.free(objectAddress);
    }

    ObjCClass classForNativeObject(AArch64Cpu cpu,long objectAddress) {
        if (cpu == null || objectAddress == 0) throw new IllegalArgumentException("CPU and object address are required");
        long isa = cpu.memory.read(objectAddress,8);
        ObjCClass type = classesByAddress.get(isa);
        if (type == null) throw new IllegalArgumentException("object isa does not identify a registered class");
        return type;
    }

    long sendNativeObjectMessage(AArch64Cpu cpu,long receiverAddress,long selectorAddress,
                                 String selector,long[] arguments,long instructionBudget) {
        if (cpu == null || selector == null) throw new IllegalArgumentException("CPU and selector are required");
        ObjCClass type = classForNativeObject(cpu,receiverAddress);
        RuntimeObject receiver = new RuntimeObject(type,receiverAddress);
        long[] args = arguments == null ? new long[0] : arguments;
        while (type != null) {
            BridgeMethod bridge = bridgeMethods.get(methodKey(type.name,selector));
            if (bridge != null) {
                Object result = bridge.invoke(receiver,boxArguments(args));
                if (result == null) return 0;
                if (result instanceof Number) return ((Number)result).longValue();
                throw new UnsupportedOperationException("native bridge result is not an integer/pointer value");
            }
            for (ObjCMethod method : type.instanceMethods) {
                if (selector.equals(method.selector))
                    return invokeNativeImp(cpu,method,receiverAddress,selectorAddress,args,instructionBudget);
            }
            type = classesByAddress.get(type.superclassAddress);
            receiver = new RuntimeObject(type,receiverAddress);
        }
        throw new IllegalArgumentException("unrecognized native Objective-C selector: " + selector);
    }

    private static Object[] boxArguments(long[] args) {
        Object[] result = new Object[args.length];
        for (int i=0;i<args.length;i++) result[i]=Long.valueOf(args[i]);
        return result;
    }

    RuntimeObject alloc(String className) {
        ObjCClass type = classesByName.get(className);
        if (type == null) throw new IllegalArgumentException("Objective-C class not found: " + className);
        return new RuntimeObject(type);
    }

    Object sendMessage(RuntimeObject receiver, String selector, Object... arguments) {
        if (receiver == null || selector == null) throw new IllegalArgumentException("receiver and selector are required");
        ObjCClass type = receiver.type;
        while (type != null) {
            BridgeMethod bridge = bridgeMethods.get(methodKey(type.name, selector));
            if (bridge != null) return bridge.invoke(receiver, arguments);
            if (containsMethod(type.instanceMethods, selector)) {
                throw new UnsupportedOperationException("native IMP for " + type.name + " " + selector
                        + " is parsed but cannot run until the ARM64 instruction backend exists");
            }
            type = classesByAddress.get(type.superclassAddress);
        }
        throw new IllegalArgumentException("unrecognized selector: " + selector);
    }

    /**
     * Invokes a parsed native Objective-C IMP through the AArch64 interpreter.
     * Arguments follow the arm64 Darwin integer ABI: self=x0, _cmd=x1,
     * explicit arguments begin at x2, and the return value is x0.
     */
    long sendNativeMessage(AArch64Cpu cpu, String className, boolean classMethod,
                           long receiverAddress, long selectorAddress, String selector,
                           long[] arguments, long instructionBudget) {
        if (cpu == null || className == null || selector == null)
            throw new IllegalArgumentException("CPU, class and selector are required");
        ObjCClass type = classesByName.get(className);
        while (type != null) {
            List<ObjCMethod> methods = classMethod ? type.classMethods : type.instanceMethods;
            for (ObjCMethod method : methods) {
                if (selector.equals(method.selector)) {
                    return invokeNativeImp(cpu, method, receiverAddress, selectorAddress,
                            arguments, instructionBudget);
                }
            }
            type = classesByAddress.get(type.superclassAddress);
        }
        throw new IllegalArgumentException("unrecognized native selector: " + className + " " + selector);
    }

    static long invokeNativeImp(AArch64Cpu cpu, ObjCMethod method, long receiverAddress,
                                long selectorAddress, long[] arguments, long instructionBudget) {
        if (cpu == null || method == null) throw new IllegalArgumentException("CPU and IMP metadata are required");
        long[] args = arguments == null ? new long[0] : arguments;
        if (args.length > 6) throw new IllegalArgumentException("at most six integer/pointer arguments are supported");
        // Clear caller-saved argument/scratch registers, preserve x19-x29 and SP.
        for (int i = 0; i <= 17; i++) cpu.setRegister(i, 0);
        cpu.setRegister(0, receiverAddress);
        cpu.setRegister(1, selectorAddress);
        for (int i = 0; i < args.length; i++) cpu.setRegister(i + 2, args[i]);
        cpu.setRegister(30, 0); // top-level return sentinel
        return cpu.run(method.implementation, instructionBudget).x0;
    }

    boolean respondsToSelector(String className, String selector) {
        ObjCClass type = classesByName.get(className);
        while (type != null) {
            if (bridgeMethods.containsKey(methodKey(type.name, selector))
                    || containsMethod(type.instanceMethods, selector)) return true;
            type = classesByAddress.get(type.superclassAddress);
        }
        return false;
    }

    ObjCClass findClass(String name) { return classesByName.get(name); }
    int classCount() { return classesByAddress.size(); }
    List<String> warnings() { return Collections.unmodifiableList(warnings); }
    List<ObjCClass> classes() { return Collections.unmodifiableList(new ArrayList<>(classesByName.values())); }

    private static boolean containsMethod(List<ObjCMethod> methods, String selector) {
        for (ObjCMethod method : methods) if (selector.equals(method.selector)) return true;
        return false;
    }

    private static String methodKey(String className, String selector) {
        return className + "\u0000" + selector;
    }

    private static String safeMessage(Exception ex) {
        String message = ex.getMessage();
        return message == null || message.trim().isEmpty() ? ex.getClass().getSimpleName() : message;
    }

    static final class ObjCClass {
        final long address, metaclassAddress, superclassAddress;
        final String name;
        final int flags, instanceStart, instanceSize;
        final List<ObjCMethod> instanceMethods, classMethods;

        ObjCClass(long address, long metaclassAddress, long superclassAddress, String name,
                  int flags, int instanceStart, int instanceSize,
                  List<ObjCMethod> instanceMethods, List<ObjCMethod> classMethods) {
            this.address = address;
            this.metaclassAddress = metaclassAddress;
            this.superclassAddress = superclassAddress;
            this.name = name;
            this.flags = flags;
            this.instanceStart = instanceStart;
            this.instanceSize = instanceSize;
            this.instanceMethods = Collections.unmodifiableList(new ArrayList<>(instanceMethods));
            this.classMethods = Collections.unmodifiableList(new ArrayList<>(classMethods));
        }

        boolean hasInstanceMethod(String selector) { return containsMethod(instanceMethods, selector); }
        boolean hasClassMethod(String selector) { return containsMethod(classMethods, selector); }
    }

    static final class ObjCMethod {
        final String ownerClass, selector, typeEncoding;
        final long implementation;
        final boolean classMethod;

        ObjCMethod(String ownerClass, String selector, String typeEncoding,
                   long implementation, boolean classMethod) {
            this.ownerClass = ownerClass;
            this.selector = selector;
            this.typeEncoding = typeEncoding;
            this.implementation = implementation;
            this.classMethod = classMethod;
        }
    }

    static final class RuntimeObject {
        final ObjCClass type;
        private final Map<String, Object> values = new LinkedHashMap<>();
        final long nativeAddress;
        RuntimeObject(ObjCClass type) { this(type,0); }
        RuntimeObject(ObjCClass type,long nativeAddress) {
            if (type == null) throw new IllegalArgumentException("Objective-C class is required");
            this.type = type;
            this.nativeAddress = nativeAddress;
        }
        long nativeAddress() { return nativeAddress; }
        String className() { return type.name; }
        void setValue(String key, Object value) { values.put(key, value); }
        Object value(String key) { return values.get(key); }
    }
}
