package com.kyhsgeekcode.disassembler;

import com.kyhsgeekcode.disassembler.files.ElfFile;

public class Symbol {
    boolean is64;
    long st_name;
    public long st_value;
    long st_size;
    short st_info;
    short st_other;
    short st_shndx;
    public String name = "";
    public String demangled = "";
    public Bind bind;
    public Type type;

    public void analyze() {
        bind = Bind.fromInfo(st_info);
        type = Type.fromInfo(st_info);
        demangled = ElfFile.Demangle(name);
        if ("".equals(demangled) || demangled == null)
            demangled = name;
        return;
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder();
        sb.append(name).append(" at ").append(Long.toHexString(st_value))
                .append(" with size ").append(st_size).append(" binding=")
                .append(bind).append("&type=").append(type)
                .append(" at section #").append(st_shndx);

        return sb.toString();
    }
	/*           #define STB_LOCAL  0
	 #define STB_GLOBAL 1
	 #define STB_WEAK   2

	 #define STT_NOTYPE  0
	 #define STT_OBJECT  1
	 #define STT_FUNC    2
	 #define STT_SECTION 3
	 #define STT_FILE    4
	 #define STT_COMMON  5
	 #define STT_TLS     6
	 Oh. I Think I get it. `#define ELF_ST_BIND(x)    ((x) >> 4)` `#define ELF_ST_TYPE(x)    (((unsigned int) x) & 0xf)` that means that if `st_info == 34` then it means `STB_WEAK` **and** `STT_FUNC` because `34 >> 4 == 2` and `34 & 0xff == 2`. Is that right?


     https://stackoverflow.com/q/48181509/8614565*/

    public enum Bind {
        STB_LOCAL(0),
        STB_GLOBAL(1),
        STB_WEAK(2),
        STB_GNU_UNIQUE(10),
        UNKNOWN(-1);

        private final int value;

        Bind(int value) {
            this.value = value;
        }

        /**
         * @param info the st_info field, which holds the binding in its upper 4 bits
         */
        static Bind fromInfo(int info) {
            int value = (info >> 4) & 0xf;
            for (Bind bind : values()) {
                if (bind.value == value)
                    return bind;
            }
            return UNKNOWN;
        }
    }

    public enum Type {
        STT_NOTYPE(0),
        STT_OBJECT(1),
        STT_FUNC(2),
        STT_SECTION(3),
        STT_FILE(4),
        STT_COMMON(5),
        STT_TLS(6),
        STT_GNU_IFUNC(10),
        UNKNOWN(-1);

        private final int value;

        Type(int value) {
            this.value = value;
        }

        /**
         * @param info the st_info field, which holds the type in its lower 4 bits
         */
        static Type fromInfo(int info) {
            int value = info & 0xf;
            for (Type type : values()) {
                if (type.value == value)
                    return type;
            }
            return UNKNOWN;
        }
    }

}
