- Argo CD plugin: the hold for an added `InferenceService` now says which model it is changed to (`model is "<value>"
  (<field>)`), because the plugin registers the rendered tree as added objects and sent no values. The reason shows the
  new model only; `clearance register` still shows old and new. Other kinds are tiered as before. Docs: the `gate.md`
  sentence that said the reason names the field only is corrected, and the Role for `inferenceservices` is added to the
  OpenShift and Argo CD plugin install pages. Closes #443.
