vtable BaseView {
    [0] void Before();
    [1] ~BaseView();
    [2] void After();
}

vtable DerivedView : BaseView {
    [1] ~DerivedView();
    [4] void Last();
}

vtable DerivedView as Side : BaseView;
