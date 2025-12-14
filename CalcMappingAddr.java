// @category Listing
// @menupath Tools.Map Address From Base (Copy)

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;

public class MapAddressFromBaseCopy extends GhidraScript {
    @Override
    protected void run() throws Exception {
        Address a = getCurrentAddress();
        if (a == null) { popup("行を選択してください"); return; }

        Address img = currentProgram.getImageBase();
        long newBase = askLong("New Base", "マップ先ベースアドレス (hex OK)");
        long offset = a.subtract(img);
        long mapped = newBase + offset;

        String mappedStr = String.format("0x%X", mapped);

        // ★ これでクリップボードへ
        setClipboardContents(mappedStr);

        popup("Mapped Address をコピーしました:\n" + mappedStr);
    }
}
