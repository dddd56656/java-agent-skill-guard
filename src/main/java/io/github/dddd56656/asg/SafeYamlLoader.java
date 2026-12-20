package io.github.dddd56656.asg;

import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.error.YAMLException;

import java.util.Map;

/**
 * Hardened SnakeYAML 2.2 loader blocking arbitrary class instantiation, duplicate keys,
 * recursive keys, alias expansion bombs, excessive nesting depth, and oversized payloads.
 */
public final class SafeYamlLoader {

    public static final int CODE_POINT_LIMIT = 262_144;
    public static final int NESTING_DEPTH_LIMIT = 16;
    public static final int MAX_ALIASES_FOR_COLLECTIONS = 10;

    private SafeYamlLoader() {
    }

    public static LoaderOptions createHardenedOptions() {
        LoaderOptions options = new LoaderOptions();
        options.setAllowDuplicateKeys(false);
        options.setAllowRecursiveKeys(false);
        options.setCodePointLimit(CODE_POINT_LIMIT);
        options.setNestingDepthLimit(NESTING_DEPTH_LIMIT);
        options.setMaxAliasesForCollections(MAX_ALIASES_FOR_COLLECTIONS);
        options.setEnumCaseSensitive(true);
        options.setProcessComments(false);
        return options;
    }

    public static Map<String, Object> parseMapping(String yamlText) {
        LoaderOptions options = createHardenedOptions();
        Yaml yaml = new Yaml(new SafeConstructor(options));
        Object loaded = yaml.load(yamlText);
        if (loaded == null) {
            throw new YAMLException("YAML document is empty; expected a mapping object");
        }
        if (!(loaded instanceof Map<?, ?> rawMap)) {
            throw new YAMLException("YAML root must be a mapping object, found " + loaded.getClass().getSimpleName());
        }
        return toStringKeyMap(rawMap);
    }

    private static Map<String, Object> toStringKeyMap(Map<?, ?> rawMap) {
        java.util.LinkedHashMap<String, Object> out = new java.util.LinkedHashMap<>();
        for (Map.Entry<?, ?> entry : rawMap.entrySet()) {
            if (!(entry.getKey() instanceof String key)) {
                throw new YAMLException("YAML mapping contains non-string key: " + entry.getKey());
            }
            out.put(key, normalizeValue(entry.getValue()));
        }
        return out;
    }

    private static Object normalizeValue(Object val) {
        if (val instanceof Map<?, ?> m) {
            return toStringKeyMap(m);
        }
        if (val instanceof java.util.List<?> list) {
            java.util.ArrayList<Object> out = new java.util.ArrayList<>(list.size());
            for (Object item : list) {
                out.add(normalizeValue(item));
            }
            return out;
        }
        return val;
    }
}
