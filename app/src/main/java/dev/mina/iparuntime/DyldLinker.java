package dev.mina.iparuntime;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Minimal multi-image dyld-style dependency loader.
 *
 * It resolves ordinary dependency ordinals, self/main/flat/weak lookup, export
 * trie symbols and re-exports. Dependency cycles encountered while a binary's
 * fixups are being applied are rejected rather than being partially linked.
 */
final class DyldLinker {
    interface LibraryProvider {
        /** Return the raw Mach-O/dylib bytes for this install name, or null if absent. */
        byte[] load(String installName) throws Exception;
    }

    interface SlideProvider {
        long slideFor(String installName);
    }

    private static final int MAX_IMAGES = 512;
    private static final int MAX_REEXPORT_DEPTH = 64;

    private final LibraryProvider libraryProvider;
    private final SlideProvider slideProvider;
    private final Map<String, DyldRuntime.LoadedImage> loaded = new LinkedHashMap<>();
    private final IdentityHashMap<DyldRuntime.LoadedImage, String> imageNames = new IdentityHashMap<>();
    private final Set<String> loading = new HashSet<>();
    private String mainInstallName;
    private DyldRuntime.LoadedImage mainImage;

    DyldLinker(LibraryProvider libraryProvider, SlideProvider slideProvider) {
        if (libraryProvider == null || slideProvider == null)
            throw new IllegalArgumentException("library and slide providers are required");
        this.libraryProvider = libraryProvider;
        this.slideProvider = slideProvider;
    }

    DyldRuntime.LoadedImage loadMain(String installName, byte[] mainMachO) {
        if (mainInstallName != null) throw new IllegalStateException("main executable already loaded");
        if (installName == null || installName.isEmpty() || mainMachO == null)
            throw new IllegalArgumentException("main install name and Mach-O bytes are required");
        mainInstallName = installName;
        mainImage = loadImage(installName, mainMachO);
        preloadDependencies(mainImage, new HashSet<String>());
        return mainImage;
    }

    DyldRuntime.LoadedImage mainImage() {
        if (mainImage == null) throw new IllegalStateException("main executable is not loaded");
        return mainImage;
    }

    DyldRuntime.LoadedImage image(String installName) {
        return loaded.get(installName);
    }

    List<String> loadedInstallNames() {
        return Collections.unmodifiableList(new ArrayList<>(loaded.keySet()));
    }

    List<DyldRuntime.LoadedImage> loadedImages() {
        return Collections.unmodifiableList(new ArrayList<>(loaded.values()));
    }

    private DyldRuntime.LoadedImage loadImage(String installName, byte[] bytes) {
        DyldRuntime.LoadedImage existing = loaded.get(installName);
        if (existing != null) return existing;
        if (loading.contains(installName))
            throw new IllegalArgumentException("cyclic dependency encountered while applying fixups: " + installName);
        if (loaded.size() >= MAX_IMAGES)
            throw new IllegalArgumentException("dyld image count exceeds safety limit");

        loading.add(installName);
        try {
            long slide = slideProvider.slideFor(installName);
            DyldRuntime.LoadedImage image = DyldRuntime.load(bytes, slide,
                    (requester, symbol) -> resolveImport(installName, requester, symbol));
            loaded.put(installName, image);
            imageNames.put(image, installName);
            return image;
        } finally {
            loading.remove(installName);
        }
    }

    private long resolveImport(String requesterName, DyldRuntime.LoadedImage requester,
                               DyldImportTable.Entry symbol) throws Exception {
        int ordinal = symbol.libraryOrdinal;
        if (ordinal == 0) return resolveExport(requester, symbol.symbol, requesterName, new HashSet<ExportVisit>());
        if (ordinal == -1) {
            DyldRuntime.LoadedImage main = mainImage;
            if (main == null && requesterName.equals(mainInstallName)) main = requester;
            if (main == null)
                throw new IllegalArgumentException("main executable is not mapped yet for import " + symbol.symbol);
            return resolveExport(main, symbol.symbol, mainInstallName, new HashSet<ExportVisit>());
        }
        if (ordinal == -2 || ordinal == -3) {
            long found = resolveFlat(requester, requesterName, symbol.symbol);
            if (found != 0 || ordinal == -3) return found; // weak lookup may remain unresolved
            throw new IllegalArgumentException("flat lookup could not resolve " + symbol.symbol);
        }
        if (ordinal < 0)
            throw new IllegalArgumentException("unsupported special dylib ordinal " + ordinal);
        if (ordinal > requester.dependencies.size())
            throw new IllegalArgumentException("library ordinal " + ordinal + " exceeds dependency table");

        String dependencyName = requester.dependencies.get(ordinal - 1);
        DyldRuntime.LoadedImage dependency = loadDependency(dependencyName);
        return resolveExport(dependency, symbol.symbol, dependencyName, new HashSet<ExportVisit>());
    }

    private DyldRuntime.LoadedImage loadDependency(String installName) throws Exception {
        DyldRuntime.LoadedImage image = loaded.get(installName);
        if (image != null) return image;
        if (loading.contains(installName))
            throw new IllegalArgumentException("cyclic dylib dependency requires two-phase mapping: " + installName);
        byte[] bytes = libraryProvider.load(installName);
        if (bytes == null) throw new IllegalArgumentException("dylib not found: " + installName);
        return loadImage(installName, bytes);
    }

    private void preloadDependencies(DyldRuntime.LoadedImage image, Set<String> visited) {
        String name = imageNames.get(image);
        if (name == null || !visited.add(name)) return;
        for (String dependency : image.dependencies) {
            try {
                DyldRuntime.LoadedImage target = loadDependency(dependency);
                preloadDependencies(target, visited);
            } catch (Exception ex) {
                image.warnings.add("dependency " + dependency + " was not loaded: " + safeMessage(ex));
            }
        }
    }

    private long resolveFlat(DyldRuntime.LoadedImage requester, String requesterName, String symbol) {
        long found = resolveExport(requester, symbol, requesterName, new HashSet<ExportVisit>());
        if (found != 0) return found;
        for (Map.Entry<String, DyldRuntime.LoadedImage> entry : loaded.entrySet()) {
            if (entry.getValue() == requester) continue;
            found = resolveExport(entry.getValue(), symbol, entry.getKey(), new HashSet<ExportVisit>());
            if (found != 0) return found;
        }
        return 0;
    }

    private long resolveExport(DyldRuntime.LoadedImage image, String symbol, String imageName,
                               Set<ExportVisit> visited) {
        if (image == null || symbol == null) return 0;
        ExportVisit visit = new ExportVisit(image, symbol);
        if (!visited.add(visit) || visited.size() > MAX_REEXPORT_DEPTH) return 0;
        DyldExportTrie.Export export = image.exports.get(symbol);
        if (export == null) return 0;
        if (!export.reexport) return image.lookupExport(symbol);

        long ordinal = export.reexportOrdinal;
        if (ordinal <= 0 || ordinal > image.dependencies.size()) return 0;
        String nextName = image.dependencies.get((int) ordinal - 1);
        try {
            DyldRuntime.LoadedImage next = loadDependency(nextName);
            String nextSymbol = export.reexportName == null || export.reexportName.isEmpty()
                    ? symbol : export.reexportName;
            return resolveExport(next, nextSymbol, nextName, visited);
        } catch (Exception ex) {
            image.warnings.add("re-export " + symbol + " could not load " + nextName + ": " + safeMessage(ex));
            return 0;
        }
    }

    private static String safeMessage(Exception ex) {
        String message = ex.getMessage();
        return message == null || message.trim().isEmpty()
                ? ex.getClass().getSimpleName() : message;
    }

    private static final class ExportVisit {
        final DyldRuntime.LoadedImage image;
        final String symbol;
        ExportVisit(DyldRuntime.LoadedImage image, String symbol) {
            this.image = image;
            this.symbol = symbol;
        }
        @Override public boolean equals(Object other) {
            if (!(other instanceof ExportVisit)) return false;
            ExportVisit that = (ExportVisit) other;
            return image == that.image && symbol.equals(that.symbol);
        }
        @Override public int hashCode() {
            return System.identityHashCode(image) * 31 + symbol.hashCode();
        }
    }
}
