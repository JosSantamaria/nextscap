// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Joset A. Cervantes Santamaria

import { xml } from "@codemirror/lang-xml";
import { defaultHighlightStyle, syntaxHighlighting } from "@codemirror/language";
import { EditorState } from "@codemirror/state";
import { EditorView, lineNumbers } from "@codemirror/view";
import { useEffect, useRef } from "react";

interface Props {
  text: string;
  startLine: number;
}

/** Read-only XML viewer. Editing arrives with the tailoring/editor tasks. */
export function SourceView({ text, startLine }: Props) {
  const host = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!host.current) return;
    const view = new EditorView({
      parent: host.current,
      state: EditorState.create({
        doc: text,
        extensions: [
          EditorState.readOnly.of(true),
          EditorView.editable.of(false),
          lineNumbers({ formatNumber: (n) => String(n + startLine - 1) }),
          syntaxHighlighting(defaultHighlightStyle),
          xml(),
          EditorView.lineWrapping,
          EditorView.contentAttributes.of({ "aria-label": "XML source (read-only)" }),
        ],
      }),
    });
    return () => view.destroy();
  }, [text, startLine]);

  return <div className="source" ref={host} />;
}
