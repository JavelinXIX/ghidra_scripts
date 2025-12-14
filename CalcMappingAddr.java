// @category Listing
// @menupath Tools.Map Address From Base (Copy)

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;

import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.datatransfer.Clipboard;

public class MapAddressFromBaseCopy extends GhidraScript {

    @Override
    protected void run() throws Exception {

        Address a = currentAddress;
        if (a == null) {
            popup("Listing上で行を選択してください");
            return;
        }

        Address img = currentProgram.getImageBase();
        long newBase = askLong("New Base", "マップ先ベースアドレス (hex OK)");

        long offset = a.getOffset() - img.getOffset();
        long mapped = newBase + offset;

        String mappedStr = String.format("0x%X", mapped);

        // ★ クリップボードへコピー（確実）
        Clipboard clipboard = Toolkit.getDefaultToolkit().getSystemClipboard();
        clipboard.setContents(new StringSelection(mappedStr), null);

        popup("Mapped Address をコピーしました:\n" + mappedStr);
    }
}
